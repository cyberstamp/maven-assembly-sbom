package dev.cyberstamp.maven.assembly.sbom;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

import org.apache.maven.artifact.Artifact;
import org.apache.maven.artifact.DefaultArtifact;
import org.apache.maven.artifact.handler.DefaultArtifactHandler;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.model.Model;
import org.apache.maven.project.MavenProject;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.component.evidence.Identity;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.graph.Dependency;
import org.eclipse.aether.resolution.ArtifactRequest;
import org.eclipse.aether.resolution.ArtifactResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import dev.cyberstamp.maven.assembly.sbom.match.MavenArtifactMatcher;
import dev.cyberstamp.maven.assembly.sbom.match.MavenMatch;

/**
 * Matches archive entries to Maven artifacts by content hash and
 * detects unpacked (exploded) archives within the assembly.
 *
 * <p>
 * This class encapsulates the artifact identification pipeline:
 * hash-based matching, unpacked artifact detection via ZIP content
 * scanning, and nested JAR identification via dependency resolution
 * or embedded {@code pom.properties}.
 * </p>
 */
class ArchiveAnalyzer {

    private static final Logger log = LoggerFactory.getLogger(ArchiveAnalyzer.class);
    public static final String JAR = "jar";
    private static final Set<String> ZIP_BASED_EXTENSIONS = Set.of(
            ".jar", ".war", ".ear", ".rar", ".par");

    private static final Comparator<String> JSON_FIRST_SBOM_ORDER = Comparator
            .<String, Boolean> comparing(p -> !p.endsWith(".cdx.json"))
            .thenComparing(Comparator.naturalOrder());

    private final EffectiveModelResolver effectiveModelResolver;
    private final RepositorySystem repoSystem;
    private final MavenProject project;
    private final MavenSession session;
    // not thread-safe — safe here because the matcher runs on a single thread
    private final MessageDigest messageDigest;
    private final boolean failOnDuplicateHash;
    private final Map<ArtifactCoords, MavenProject> reactorModuleIndex;
    private final List<Bom> externalBoms;
    private final boolean detectEmbeddedSboms;
    private final MavenArtifactMatcher mavenArtifactMatcher;
    private boolean identityEvidence = true;
    private List<Artifact> allArtifacts;
    private ArtifactHashIndex hashIndex;
    private Map<ArtifactCoords, ComponentId> lastModuleCopies = Map.of();
    private ClaimedArtifactIndex claimedArtifacts = ClaimedArtifactIndex.empty();
    private Set<Component> rejectedExternalComponents = Set.of();
    private Set<Component> matchedExternalComponents = Set.of();

    /**
     * An SBOM read from a ZIP-based artifact.
     *
     * @param entryName the SBOM's entry name inside the artifact
     * @param bom the parsed SBOM
     */
    private record NamedSbom(String entryName, Bom bom) {
    }

    /**
     * A shared outcome of looking up a jar in the claimed-artifact index and
     * cross-checking the claim against the jar's own pom.properties.
     *
     * @param artifact the claim as it stands after the cross-check
     * @param descriptors the coordinates the jar's pom.properties declare
     */
    private record CheckedClaim(ClaimedArtifactIndex.ClaimedArtifact artifact, List<ArtifactCoords> descriptors) {
    }

    /**
     * Result of scanning a ZIP file's contents against unmatched archive entries.
     *
     * @param matchedArchiveEntries archive entries matched by hash
     * @param hashToZipEntryNames content hash to ZIP entry name mapping
     */
    record ZipScanResult(Set<FileEntry> matchedArchiveEntries, Map<String, List<String>> hashToZipEntryNames) {

        /**
         * Whether at least one entry matched.
         *
         * @return {@code true} if an entry matched
         */
        boolean hasMatchedEntries() {
            return !matchedArchiveEntries.isEmpty();
        }

        /**
         * Derives the directory the archive was unpacked into: the one prefix
         * {@code D} such that every matched entry sits at {@code D} followed
         * by its path inside the archive, i.e. the archive's root landed at
         * {@code D} with its layout intact.
         *
         * <p>
         * There is no such directory, and the archive only carried files into
         * the assembly, when a matched entry does not keep its path inside the
         * archive (e.g. a wrapper directory was dropped, or the entry was
         * moved), when two entries disagree on the prefix, or when the prefix
         * is the assembly root: there the archive's files sit among
         * everything else rather than in a directory of their own.
         * </p>
         *
         * @return the prefix (with trailing slash), or {@code null} when the
         *         archive is not present as a directory
         */
        String computeUnpackPrefix() {
            String prefix = null;
            for (FileEntry entry : matchedArchiveEntries) {
                List<String> zipNames = hashToZipEntryNames.get(entry.hash());
                if (zipNames == null) {
                    return null;
                }
                String entryPrefix = null;
                for (String zipName : zipNames) {
                    if (entry.archivePath().endsWith(zipName)) {
                        String candidate = entry.archivePath().substring(
                                0, entry.archivePath().length() - zipName.length());
                        if (candidate.isEmpty() || candidate.endsWith("/")) {
                            entryPrefix = candidate;
                            break;
                        }
                    }
                }
                if (entryPrefix == null) {
                    return null;
                }
                if (prefix == null) {
                    prefix = entryPrefix;
                } else if (!prefix.equals(entryPrefix)) {
                    return null;
                }
            }
            return prefix == null || prefix.isEmpty() ? null : prefix;
        }
    }

    /**
     * Creates an analyzer with no external SBOMs and no artifact matcher, detecting
     * embedded SBOMs.
     *
     * @param effectiveModelResolver resolves the effective POM of artifacts, for their licenses
     * @param repoSystem the repository system used to resolve artifacts
     * @param project the project whose dependencies the archive entries are matched against
     * @param session the Maven session, also listing the reactor modules
     * @param messageDigest the digest the archive entries were hashed with
     * @param failOnDuplicateHash whether two artifacts with one hash fail the analysis
     */
    ArchiveAnalyzer(EffectiveModelResolver effectiveModelResolver,
            RepositorySystem repoSystem,
            MavenProject project,
            MavenSession session,
            MessageDigest messageDigest,
            boolean failOnDuplicateHash) {
        this(effectiveModelResolver, repoSystem, project, session,
                messageDigest, failOnDuplicateHash, List.of(), true, null);
    }

    /**
     * Creates an analyzer with no artifact matcher.
     *
     * @param effectiveModelResolver resolves the effective POM of artifacts, for their licenses
     * @param repoSystem the repository system used to resolve artifacts
     * @param project the project whose dependencies the archive entries are matched against
     * @param session the Maven session, also listing the reactor modules
     * @param messageDigest the digest the archive entries were hashed with
     * @param failOnDuplicateHash whether two artifacts with one hash fail the analysis
     * @param externalBoms external SBOMs whose components may claim archive entries
     * @param detectEmbeddedSboms whether to look for SBOMs inside the archive entries
     */
    ArchiveAnalyzer(EffectiveModelResolver effectiveModelResolver,
            RepositorySystem repoSystem,
            MavenProject project,
            MavenSession session,
            MessageDigest messageDigest,
            boolean failOnDuplicateHash,
            List<Bom> externalBoms,
            boolean detectEmbeddedSboms) {
        this(effectiveModelResolver, repoSystem, project, session,
                messageDigest, failOnDuplicateHash, externalBoms, detectEmbeddedSboms, null);
    }

    /**
     * Creates an analyzer.
     *
     * @param effectiveModelResolver resolves the effective POM of artifacts, for their licenses
     * @param repoSystem the repository system used to resolve artifacts
     * @param project the project whose dependencies the archive entries are matched against
     * @param session the Maven session, also listing the reactor modules
     * @param messageDigest the digest the archive entries were hashed with
     * @param failOnDuplicateHash whether two artifacts with one hash fail the analysis
     * @param externalBoms external SBOMs whose components may claim archive entries
     * @param detectEmbeddedSboms whether to look for SBOMs inside the archive entries
     * @param mavenArtifactMatcher identifies otherwise unmatched entries (e.g. by a
     *        remote checksum search), or {@code null} for none
     */
    ArchiveAnalyzer(EffectiveModelResolver effectiveModelResolver,
            RepositorySystem repoSystem,
            MavenProject project,
            MavenSession session,
            MessageDigest messageDigest,
            boolean failOnDuplicateHash,
            List<Bom> externalBoms,
            boolean detectEmbeddedSboms,
            MavenArtifactMatcher mavenArtifactMatcher) {
        this.effectiveModelResolver = effectiveModelResolver;
        this.repoSystem = repoSystem;
        this.project = project;
        this.session = session;
        this.messageDigest = messageDigest;
        this.failOnDuplicateHash = failOnDuplicateHash;
        this.reactorModuleIndex = indexReactorModules(session.getProjects());
        this.externalBoms = externalBoms;
        this.detectEmbeddedSboms = detectEmbeddedSboms;
        this.mavenArtifactMatcher = mavenArtifactMatcher;
    }

    /**
     * Indexes reactor projects by artifact id for O(1) lookup.
     */
    private static Map<ArtifactCoords, MavenProject> indexReactorModules(List<MavenProject> projects) {
        Map<ArtifactCoords, MavenProject> index = new HashMap<>(projects.size());
        for (MavenProject p : projects) {
            index.put(MavenArtifactCoords.of(p), p);
        }
        return index;
    }

    /**
     * Returns the project's resolved dependencies plus its own artifact,
     * collecting them on first access.
     */
    private List<Artifact> allArtifacts() {
        if (allArtifacts == null) {
            allArtifacts = new ArrayList<>();
            if (project.getArtifacts() != null) {
                allArtifacts.addAll(project.getArtifacts());
            }
            Artifact projectArtifact = project.getArtifact();
            if (projectArtifact != null && projectArtifact.getFile() != null) {
                allArtifacts.add(projectArtifact);
            }
        }
        return allArtifacts;
    }

    /**
     * Returns the module's copies found by the last {@link #analyze} call: the
     * first top-level copy of every artifact matched against the project's
     * own resolved artifacts (by hash, or as an unpacked artifact), keyed by
     * its coordinates.
     *
     * <p>
     * These are the copies the module's Maven resolution describes, so its
     * dependency edges are bound to them, and only to them: a copy inside an
     * unpacked WAR or overlay belongs to that archive, whose build-time
     * resolution is not known, even when the module depends on the same
     * artifact. This is analysis side-data, not stored on the model.
     * </p>
     *
     * @return the module's copies by coordinates; empty before {@code analyze}
     */
    Map<ArtifactCoords, ComponentId> moduleCopies() {
        return lastModuleCopies;
    }

    /**
     * Returns the configured external SBOM components whose Maven claim the
     * last {@link #analyze} call rejected because the matched jar's own
     * pom.properties declare another version, and that matched no other
     * entry. They describe a file the analyzer identified otherwise, so they
     * must not be merged. Compared by identity.
     *
     * @return the rejected components; never {@code null}
     */
    Set<Component> rejectedExternalComponents() {
        return rejectedExternalComponents;
    }

    /**
     * Returns the configured external SBOM components the last
     * {@link #analyze} call matched to archive entries. Compared by identity.
     *
     * @return the matched components; never {@code null}
     */
    Set<Component> matchedExternalComponents() {
        return matchedExternalComponents;
    }

    /**
     * Sets whether the components this analyzer identifies carry their
     * {@link Identification}. When {@code false} none is recorded.
     *
     * @param identityEvidence whether to record identity evidence
     */
    void setIdentityEvidence(boolean identityEvidence) {
        this.identityEvidence = identityEvidence;
    }

    /**
     * Analyzes archive entries against Maven artifacts and returns
     * the neutral component model.
     *
     * @param entries the archive file entries with content hashes
     * @param baseDirPrefix the base directory prefix to strip, or {@code null}
     * @return the assembled neutral component model
     * @throws IllegalStateException if duplicate hashes are detected
     *         and the matcher is configured to fail on duplicates
     */
    AssemblyComponents analyze(List<FileEntry> entries, String baseDirPrefix) {
        AssemblyComponentsBuilder content = new AssemblyComponentsBuilder(identityEvidence);
        Set<Artifact> matchedArtifacts = new HashSet<>();
        Map<File, List<NamedSbom>> embeddedSboms = detectEmbeddedSboms
                ? collectEmbeddedSboms()
                : Map.of();
        claimedArtifacts = buildClaimedArtifactIndex(embeddedSboms);
        rejectedExternalComponents = Set.of();
        matchedExternalComponents = Set.of();
        Map<String, FileEntry> unmatchedByPath = new HashMap<>();

        classifyArchiveEntries(entries, baseDirPrefix, content, matchedArtifacts, unmatchedByPath);
        if (!unmatchedByPath.isEmpty()) {
            detectUnpackedArtifacts(matchedArtifacts, unmatchedByPath, content);
            reclassifyEntriesUnderUnpackedArtifacts(content);
        }
        if (!unmatchedByPath.isEmpty()) {
            matchAgainstExternalSboms(unmatchedByPath);
        }
        if (!unmatchedByPath.isEmpty() && claimedArtifacts.hasClaims()) {
            matchAgainstFoundSboms(unmatchedByPath, content);
        }
        if (!unmatchedByPath.isEmpty()) {
            detectMavenMetadataInUnmatchedJars(unmatchedByPath, content);
        }
        if (!unmatchedByPath.isEmpty() && mavenArtifactMatcher != null) {
            matchUnmatchedEntries(unmatchedByPath, content);
        }
        if (detectEmbeddedSboms) {
            Set<String> detectedSbomPaths = new HashSet<>();
            detectSbomsInArtifactJars(content, detectedSbomPaths, embeddedSboms);
            detectedSbomPaths.forEach(unmatchedByPath::remove);
        }

        for (FileEntry entry : unmatchedByPath.values()) {
            content.addUnmatchedFile(entry);
        }

        // Expose the module's copies to SbomGenerator without storing them on
        // the neutral model, then assemble and return the model.
        lastModuleCopies = content.moduleCopies();
        return content.build();
    }

    /**
     * Classifies archive entries as matched or unmatched by hash lookup.
     */
    private void classifyArchiveEntries(List<FileEntry> entries,
            String baseDirPrefix,
            AssemblyComponentsBuilder content,
            Set<Artifact> matchedArtifacts,
            Map<String, FileEntry> unmatchedByPath) {
        hashIndex = new ArtifactHashIndex(allArtifacts(), messageDigest, failOnDuplicateHash);
        for (FileEntry entry : entries) {
            String relativePath = stripBaseDir(entry.archivePath(), baseDirPrefix);
            if (relativePath.isEmpty()) {
                continue;
            }
            List<Artifact> artifacts = hashIndex.lookup(entry.hash());
            if (artifacts != null) {
                for (Artifact artifact : artifacts) {
                    matchedArtifacts.add(artifact);
                    AssemblyComponentsBuilder.MavenEntry copy = content.addMavenEntry(
                            MavenArtifactCoords.of(artifact), relativePath, entry.hash(),
                            Identification.hashMatch(), true);
                    detectBundledDepsInArtifactFile(artifact, copy, content);
                }
            } else {
                unmatchedByPath.put(relativePath,
                        new FileEntry(relativePath, entry.hash(), entry.sourceFile()));
            }
        }
    }

    /**
     * Detects artifacts that were unpacked into the assembly.
     * Matched entries are removed from {@code unmatchedByPath}.
     */
    private void detectUnpackedArtifacts(Set<Artifact> matchedArtifacts, Map<String, FileEntry> unmatchedByPath,
            AssemblyComponentsBuilder content) {

        Path buildDir = Path.of(project.getBuild().getDirectory()).toAbsolutePath().normalize();
        Map<String, List<FileEntry>> entriesByHash = indexEntriesByHash(unmatchedByPath.values(), buildDir);

        for (Artifact artifact : allArtifacts()) {
            if (entriesByHash.isEmpty()) {
                break;
            }
            if (matchedArtifacts.contains(artifact)) {
                continue;
            }
            if (artifact.getFile() == null || !artifact.getFile().isFile()) {
                continue;
            }
            tryMatchUnpackedArtifact(artifact, entriesByHash, matchedArtifacts, unmatchedByPath, content);
        }
    }

    /**
     * Reclassifies top-level {@link AssemblyComponentsBuilder.MavenEntry} records
     * whose paths fall inside a detected unpacked artifact. An unpacked
     * artifact is recognized by its {@code archivePath} ending with
     * {@code '/'}. Root-level overlays (empty archivePath) are skipped
     * to avoid reclassifying independent top-level entries. When
     * multiple prefixes match, the longest prefix wins to correctly
     * handle nested unpacked archives.
     *
     * <p>
     * Entries that belong to an unpacked artifact are removed from the
     * top-level list and added as {@link AssemblyComponentsBuilder.NestedMavenEntry}
     * records under the unpacked parent.
     * </p>
     */
    private static void reclassifyEntriesUnderUnpackedArtifacts(AssemblyComponentsBuilder content) {
        // collect unpacked artifact prefixes → parent coords
        Map<String, AssemblyComponentsBuilder.MavenEntry> prefixToParent = null;
        for (AssemblyComponentsBuilder.MavenEntry entry : content.mavenEntries()) {
            String path = entry.archivePath();
            if (path != null && path.endsWith("/")) {
                if (prefixToParent == null) {
                    prefixToParent = new HashMap<>();
                }
                prefixToParent.put(path, entry);
            }
        }
        if (prefixToParent == null) {
            return;
        }

        var it = content.mavenEntries().iterator();
        while (it.hasNext()) {
            AssemblyComponentsBuilder.MavenEntry entry = it.next();
            String path = entry.archivePath();
            if (path == null || path.endsWith("/") || path.isEmpty()) {
                continue;
            }
            // match the longest prefix to handle nested unpacked archives
            String longestPrefix = null;
            for (String pfx : prefixToParent.keySet()) {
                if (path.startsWith(pfx)
                        && (longestPrefix == null || pfx.length() > longestPrefix.length())) {
                    longestPrefix = pfx;
                }
            }
            if (longestPrefix != null) {
                AssemblyComponentsBuilder.MavenEntry parent = prefixToParent.get(longestPrefix);
                if (!parent.artifactId().equals(entry.artifactId())) {
                    it.remove();
                    // The copy came with the unpacked archive, not with the
                    // module, even though it matched the module's artifact
                    // first: the archive's build-time resolution is not
                    // known, so neither are its dependencies. It keeps its
                    // id, so the bundled copies already nested under it stay
                    // with it.
                    content.addNestedEntry(new AssemblyComponentsBuilder.NestedMavenEntry(
                            entry.id(), parent.id(), entry.artifactId(),
                            entry.archivePath(), entry.hash(), entry.identification(), false));
                }
            }
        }
    }

    /**
     * Indexes entries by content hash, excluding project source files.
     *
     * <p>
     * Entries whose {@link FileEntry#sourceFile() sourceFile}
     * resolves outside the project's build output directory are considered
     * project source files (e.g. {@code LICENSE.txt} included via a
     * {@code <fileSet>}) and are excluded from the index. This prevents
     * false-positive unpack detection when a dependency jar happens to
     * contain a file with the same hash as a project source file.
     * </p>
     */
    private static Map<String, List<FileEntry>> indexEntriesByHash(Iterable<FileEntry> entries, Path buildDir) {
        Map<String, List<FileEntry>> index = new HashMap<>();
        for (FileEntry e : entries) {
            if (e.hash() != null && !isProjectSourceFile(e, buildDir)) {
                index.computeIfAbsent(e.hash(), k -> new ArrayList<>(1)).add(e);
            }
        }
        return index;
    }

    /**
     * Returns {@code true} if the entry originates from a project source
     * file rather than a build output. An entry is considered a project
     * source file when its {@code sourceFile} is known and does not
     * reside under the project's build directory.
     */
    private static boolean isProjectSourceFile(FileEntry entry, Path buildDir) {
        if (entry.sourceFile() == null) {
            return false;
        }
        return !entry.sourceFile().toPath().startsWith(buildDir);
    }

    /**
     * Scans unmatched JAR entries for embedded {@code pom.properties}
     * to identify non-dependency JARs as Maven components.
     * Identified entries are removed from {@code unmatchedByPath}.
     */
    private static void detectMavenMetadataInUnmatchedJars(
            Map<String, FileEntry> unmatchedByPath,
            AssemblyComponentsBuilder content) {
        Set<String> alreadyProcessed = content.fileNestedByPath().keySet();
        var it = unmatchedByPath.values().iterator();
        while (it.hasNext()) {
            FileEntry fileEntry = it.next();
            if (fileEntry.sourceFile() == null
                    || !fileEntry.sourceFile().isFile()
                    || !hasZipBasedExtension(fileEntry.archivePath())
                    || alreadyProcessed.contains(fileEntry.archivePath())) {
                continue;
            }
            try (ZipFile zf = new ZipFile(fileEntry.sourceFile())) {
                List<Properties> allProps = readPomPropertiesFromZip(zf);
                if (allProps.isEmpty()) {
                    continue;
                }
                boolean identified = allProps.size() == 1
                        ? registerFromStandaloneProps(allProps.get(0), fileEntry, content,
                                Identification.pomProperties()) != null
                        : registerStandaloneShadedJar(allProps, fileEntry, content);
                if (identified) {
                    it.remove();
                }
            } catch (IOException e) {
                log.debug("Could not read {} for Maven metadata", fileEntry.sourceFile(), e);
            }
        }
    }

    /**
     * Offers still-unmatched entries (files that no local/offline technique
     * could identify) to the configured {@link MavenArtifactMatcher}.
     * Identified entries are removed from {@code unmatchedByPath}, exactly as
     * {@link #detectMavenMetadataInUnmatchedJars} does for local
     * {@code pom.properties} hits — this is the last resort, run only once
     * every free, local technique has had its chance.
     */
    private void matchUnmatchedEntries(Map<String, FileEntry> unmatchedByPath, AssemblyComponentsBuilder content) {
        var it = unmatchedByPath.entrySet().iterator();
        while (it.hasNext()) {
            FileEntry fileEntry = it.next().getValue();
            Optional<MavenMatch> match = mavenArtifactMatcher.match(fileEntry);
            if (match.isEmpty()) {
                continue;
            }
            ArtifactCoords coords = match.get().coords();
            ComponentId owner = content.addMavenEntry(
                    coords, fileEntry.archivePath(), fileEntry.hash(), match.get().identification(), false).id();
            List<ArtifactCoords> bundled = content.fileNestedByPath().remove(fileEntry.archivePath());
            if (bundled != null) {
                for (ArtifactCoords c : bundled) {
                    if (c.equals(coords)) {
                        // the outer artifact was one of the shaded-JAR
                        // candidates we couldn't pick an owner from; don't
                        // nest it under itself
                        continue;
                    }
                    content.addNestedEntry(owner, c, null, null, Identification.pomProperties(), false);
                }
            }
            it.remove();
        }
    }

    /**
     * Identifies still-unmatched top-level entries from the found-SBOM
     * index, ahead of their pom.properties. Each claim is cross-checked
     * against the jar's own descriptors; a rejected claim leaves the entry
     * to the pom.properties step. Descriptors other than the owner are
     * nested under it as bundled dependencies.
     */
    private void matchAgainstFoundSboms(Map<String, FileEntry> unmatchedByPath, AssemblyComponentsBuilder content) {
        var it = unmatchedByPath.values().iterator();
        while (it.hasNext()) {
            FileEntry fileEntry = it.next();
            Optional<CheckedClaim> checked = checkedClaim(fileEntry.hash(), () -> readTopLevelDescriptors(fileEntry));
            if (checked.isEmpty()) {
                continue;
            }
            ArtifactCoords coords = checked.get().artifact().coords();
            AssemblyComponentsBuilder.MavenEntry owner = content.addMavenEntry(
                    coords, fileEntry.archivePath(), fileEntry.hash(), checked.get().artifact().identification(),
                    false);
            registerBundled(owner.id(), bundledBesides(checked.get().descriptors(), coords), content);
            it.remove();
        }
    }

    /**
     * Reads the {@code pom.properties} descriptors of a zip-based entry, to cross-check
     * an SBOM's claim about it.
     *
     * @param fileEntry the archive entry
     * @return the descriptors, or an empty list if the entry is not a readable zip
     */
    private static List<Properties> readTopLevelDescriptors(FileEntry fileEntry) {
        if (!hasZipBasedExtension(fileEntry.archivePath())) {
            return List.of();
        }
        if (fileEntry.sourceFile() == null || !fileEntry.sourceFile().isFile()) {
            log.debug("Cannot read {} to cross-check SBOM claims against its pom.properties;"
                    + " treating it as having none", fileEntry.archivePath());
            return List.of();
        }
        try (ZipFile zf = new ZipFile(fileEntry.sourceFile())) {
            return readPomPropertiesFromZip(zf);
        } catch (IOException e) {
            log.debug("Could not read {} for Maven metadata", fileEntry.sourceFile(), e);
            return List.of();
        }
    }

    /**
     * Registers a standalone JAR as a Maven entry from pom.properties.
     *
     * @return the registered entry, or {@code null} if required properties
     *         are missing
     */
    private static AssemblyComponentsBuilder.Entry registerFromStandaloneProps(Properties props,
            FileEntry fileEntry, AssemblyComponentsBuilder content, Identification identification) {
        String gId = props.getProperty("groupId");
        String aId = props.getProperty("artifactId");
        String ver = props.getProperty("version");
        if (gId == null || aId == null || ver == null) {
            return null;
        }
        return content.addMavenEntry(ArtifactCoords.of(gId, aId, ver), fileEntry.archivePath(), fileEntry.hash(),
                identification, false);
    }

    /**
     * Handles a standalone shaded JAR (multiple pom.properties, not a
     * known project dependency). Uses filename matching to determine
     * the owner, same logic as nested shaded JARs.
     *
     * @return {@code true} if the owner was identified and registered
     */
    private static boolean registerStandaloneShadedJar(List<Properties> allProps,
            FileEntry fileEntry, AssemblyComponentsBuilder content) {
        return resolveAndRegisterShadedOwner(allProps, fileEntry, content,
                fileEntry.archivePath(),
                props -> registerFromStandaloneProps(props, fileEntry, content,
                        Identification.pomPropertiesFilenameOwner()));
    }

    /**
     * Shared resolve/register/fallback flow for shaded JARs with multiple
     * pom.properties. Resolves the owner by filename, delegates registration
     * to the caller-provided function, and falls back to file-nested
     * recording on failure.
     *
     * @param registerOwner registers the owner and returns its entry, or null on failure
     * @return {@code true} if the owner was identified and registered
     */
    private static boolean resolveAndRegisterShadedOwner(
            List<Properties> allProps, FileEntry archiveEntry,
            AssemblyComponentsBuilder content, String pathForFilename,
            Function<Properties, AssemblyComponentsBuilder.Entry> registerOwner) {
        Properties owner = resolveOwnerByFilename(allProps, SbomUtils.extractFileName(pathForFilename));
        if (owner == null) {
            log.debug("Could not determine owner of shaded JAR {},"
                    + " nesting all under file", pathForFilename);
            recordAllAsFileNested(archiveEntry, allProps, content);
            return false;
        }
        AssemblyComponentsBuilder.Entry ownerEntry = registerOwner.apply(owner);
        if (ownerEntry == null) {
            recordAllAsFileNested(archiveEntry, allProps, content);
            return false;
        }
        registerBundledDependencies(ownerEntry, allProps, content);
        return true;
    }

    /**
     * Strips the base directory prefix from an archive path.
     */
    private static String stripBaseDir(String archivePath, String baseDirPrefix) {
        if (baseDirPrefix != null && archivePath.startsWith(baseDirPrefix)) {
            return archivePath.substring(baseDirPrefix.length());
        }
        return archivePath;
    }

    /**
     * Whether a path names a zip-based archive (a jar, war, ear and the like).
     *
     * @param path an archive path
     * @return {@code true} for a zip-based extension
     */
    private static boolean hasZipBasedExtension(String path) {
        int dot = path.lastIndexOf('.');
        return dot >= 0 && ZIP_BASED_EXTENSIONS.contains(path.substring(dot));
    }

    /**
     * Attempts to match a single artifact as an unpacked archive.
     * Entries that match the archive content but cannot be positively
     * identified are preserved in {@code unmatchedByPath} so they
     * appear as file components in the final BOM. When pom.properties
     * are found inside an unidentified entry, the discovered artifacts
     * are recorded as file-nested entries.
     */
    private void tryMatchUnpackedArtifact(Artifact artifact,
            Map<String, List<FileEntry>> entriesByHash,
            Set<Artifact> matchedArtifacts,
            Map<String, FileEntry> unmatchedByPath,
            AssemblyComponentsBuilder content) {
        try (ZipFile zf = new ZipFile(artifact.getFile())) {
            ZipScanResult scan = scanZipForMatches(zf, entriesByHash);
            if (!scan.hasMatchedEntries()) {
                return;
            }

            matchedArtifacts.add(artifact);
            String occurrence = scan.computeUnpackPrefix();
            ComponentId parent;
            if (occurrence == null) {
                // The archive only carried files into the assembly: it is
                // described, with the hash of the artifact it is, but not
                // shipped.
                log.debug("{} is not present as a directory: recording it as a carrier of its files", artifact);
                parent = content.addMavenEntry(
                        MavenArtifactCoords.of(artifact), null, hashIndex.hashOf(artifact),
                        Identification.unpackedContentMatch(), true).id();
                content.markCarrier(parent);
            } else {
                // Present as a directory: the archive's hash describes bytes
                // that are not shipped.
                parent = content.addMavenEntry(
                        MavenArtifactCoords.of(artifact), occurrence, null,
                        Identification.unpackedContentMatch(), true).id();
            }

            Map<String, Artifact> nestedArtifactsByHash = buildNestedArtifactHashMap(artifact);

            for (FileEntry archiveEntry : scan.matchedArchiveEntries) {
                boolean identified = identifyNestedArtifact(archiveEntry, zf,
                        scan.hashToZipEntryNames, nestedArtifactsByHash,
                        parent, matchedArtifacts, content);
                if (identified) {
                    unmatchedByPath.remove(archiveEntry.archivePath());
                } else if (occurrence == null) {
                    // a file the carrier brought: whatever it ends up as
                    // (identified later, or a file component) came from it
                    content.addCarriedPath(parent, archiveEntry.archivePath());
                }
                entriesByHash.remove(archiveEntry.hash());
            }
        } catch (IOException e) {
            log.debug("Could not read {} as ZIP, skipping unpacked detection",
                    artifact.getFile(), e);
        }
    }

    /**
     * Scans ZIP entries and matches hashes against unmatched archive entries.
     */
    private ZipScanResult scanZipForMatches(ZipFile zf,
            Map<String, List<FileEntry>> entriesByHash)
            throws IOException {
        Set<FileEntry> matchedArchiveEntries = new HashSet<>();
        Map<String, List<String>> hashToZipEntryNames = new HashMap<>();

        Enumeration<? extends ZipEntry> zipEntries = zf.entries();
        while (zipEntries.hasMoreElements()) {
            ZipEntry ze = zipEntries.nextElement();
            if (ze.isDirectory()) {
                continue;
            }
            String hash;
            try (InputStream entryStream = zf.getInputStream(ze)) {
                hash = SbomUtils.computeHash(messageDigest, entryStream);
            }
            hashToZipEntryNames.computeIfAbsent(hash, k -> new ArrayList<>(1))
                    .add(ze.getName());
            List<FileEntry> matching = entriesByHash.get(hash);
            if (matching != null) {
                matchedArchiveEntries.addAll(matching);
            }
        }
        return new ZipScanResult(matchedArchiveEntries, hashToZipEntryNames);
    }

    /**
     * Identifies a nested artifact via hash lookup or pom.properties fallback.
     *
     * @return {@code true} if the artifact was positively identified
     */
    private boolean identifyNestedArtifact(FileEntry archiveEntry, ZipFile parentZip,
            Map<String, List<String>> hashToZipEntryNames,
            Map<String, Artifact> nestedArtifactsByHash,
            ComponentId parentId, Set<Artifact> matchedArtifacts,
            AssemblyComponentsBuilder content) {
        if (archiveEntry.hash() != null) {
            Artifact nestedArtifact = nestedArtifactsByHash.get(archiveEntry.hash());
            if (nestedArtifact != null) {
                AssemblyComponentsBuilder.Entry copy = registerNestedArtifact(nestedArtifact, archiveEntry, parentId,
                        matchedArtifacts, content, Identification.hashMatch());
                detectBundledDependencies(archiveEntry, parentZip, hashToZipEntryNames, copy, content);
                return true;
            }
        }
        if (identifyNestedFromFoundSbom(archiveEntry, parentZip, hashToZipEntryNames, parentId, matchedArtifacts, content)) {
            return true;
        }
        return tryIdentifyFromPomProperties(archiveEntry, parentZip, hashToZipEntryNames, parentId, matchedArtifacts, content);
    }

    /**
     * Identifies a jar nested in an unpacked artifact from the found-SBOM
     * index, cross-checking the claim against the jar's own pom.properties.
     *
     * @return {@code true} if the jar was identified this way
     */
    private boolean identifyNestedFromFoundSbom(FileEntry archiveEntry, ZipFile parentZip,
            Map<String, List<String>> hashToZipEntryNames, ComponentId parentId,
            Set<Artifact> matchedArtifacts, AssemblyComponentsBuilder content) {
        Optional<CheckedClaim> checked = checkedClaim(archiveEntry.hash(), () -> {
            List<String> zipEntryNames = hashToZipEntryNames.get(archiveEntry.hash());
            return zipEntryNames == null || zipEntryNames.isEmpty()
                    ? List.of()
                    : readAllPomProperties(parentZip, zipEntryNames.get(0));
        });
        if (checked.isEmpty()) {
            return false;
        }
        Artifact nested = toArtifact(checked.get().artifact().coords());
        AssemblyComponentsBuilder.Entry copy = registerNestedArtifact(nested, archiveEntry, parentId,
                matchedArtifacts, content, checked.get().artifact().identification());
        registerBundled(copy.id(), bundledBesides(checked.get().descriptors(), copy.artifactId()), content);
        return true;
    }

    /**
     * Looks up a content hash among the artifacts claimed by embedded SBOMs
     * and cross-checks the claim against the jar's own pom.properties, which
     * are read only on a hit.
     *
     * @return the claim as it stands with the jar's descriptors, or empty if
     *         there is none or the cross-check rejected it
     */
    private Optional<CheckedClaim> checkedClaim(String hash, Supplier<List<Properties>> descriptorReader) {
        Optional<ClaimedArtifactIndex.ClaimedArtifact> claim = claimedArtifacts.lookup(hash);
        if (claim.isEmpty()) {
            return Optional.empty();
        }
        List<ArtifactCoords> descriptors = descriptorCoords(descriptorReader.get());
        return ClaimedArtifactIndex.crossCheck(claim.get(), descriptors)
                .map(checked -> new CheckedClaim(checked, descriptors));
    }

    /**
     * Returns the descriptors other than the owner's own (GAV comparison).
     * Unlike {@link BundledArtifactScanner#nonOwner}, a lone descriptor is
     * kept when it is not the owner's: an SBOM-identified jar may shade an
     * artifact together with its pom.properties while lacking its own.
     */
    private static List<ArtifactCoords> bundledBesides(List<ArtifactCoords> descriptors, ArtifactCoords owner) {
        List<ArtifactCoords> result = new ArrayList<>(descriptors.size());
        for (ArtifactCoords d : descriptors) {
            if (!(d.groupId().equals(owner.groupId()) && d.artifactId().equals(owner.artifactId())
                    && d.version().equals(owner.version()))) {
                result.add(d);
            }
        }
        return result;
    }

    /**
     * Returns the coordinates declared by the given pom.properties, skipping
     * descriptors that lack groupId, artifactId or version.
     */
    private static List<ArtifactCoords> descriptorCoords(List<Properties> descriptors) {
        List<ArtifactCoords> result = new ArrayList<>(descriptors.size());
        for (Properties props : descriptors) {
            String gId = props.getProperty("groupId");
            String aId = props.getProperty("artifactId");
            String ver = props.getProperty("version");
            if (gId != null && aId != null && ver != null) {
                result.add(ArtifactCoords.of(gId, aId, ver));
            }
        }
        return result;
    }

    /**
     * Converts coordinates to a compile-scope Maven artifact with a default handler for their type.
     *
     * @param coords the coordinates
     * @return the artifact, without a file
     */
    private static Artifact toArtifact(ArtifactCoords coords) {
        return new DefaultArtifact(coords.groupId(), coords.artifactId(), coords.version(),
                "compile", coords.type(), coords.classifier(),
                new DefaultArtifactHandler(coords.type()));
    }

    /**
     * Reads the SBOMs inside every resolved ZIP-based artifact once, keyed by
     * artifact file in coordinate order so conflict reports are stable.
     * Both the claimed-artifact index and the later merge selection
     * ({@link #detectSbomsInArtifactJars}) use this one collection.
     */
    private Map<File, List<NamedSbom>> collectEmbeddedSboms() {
        List<Artifact> candidates = new ArrayList<>();
        for (Artifact artifact : allArtifacts()) {
            File file = artifact.getFile();
            if (file != null && file.isFile() && hasZipBasedExtension(file.getName())) {
                candidates.add(artifact);
            }
        }
        candidates.sort(Comparator.comparing(a -> MavenArtifactCoords.of(a).toString()));
        Map<File, List<NamedSbom>> result = new LinkedHashMap<>();
        for (Artifact artifact : candidates) {
            result.computeIfAbsent(artifact.getFile(), ArchiveAnalyzer::parseSbomsInZip);
        }
        return result;
    }

    /**
     * Builds the claimed-artifact index from the configured external SBOMs and
     * the collected embedded ones.
     */
    private ClaimedArtifactIndex buildClaimedArtifactIndex(Map<File, List<NamedSbom>> embeddedSboms) {
        Map<File, String> coordsByFile = new HashMap<>();
        for (Artifact artifact : allArtifacts()) {
            if (artifact.getFile() != null) {
                coordsByFile.merge(artifact.getFile(), MavenArtifactCoords.of(artifact).toString(),
                        (a, b) -> a.compareTo(b) <= 0 ? a : b);
            }
        }
        Map<String, Bom> embeddedBySource = new LinkedHashMap<>();
        embeddedSboms.forEach((file, sboms) -> {
            for (NamedSbom sbom : sboms) {
                embeddedBySource.putIfAbsent(coordsByFile.get(file) + "!/" + sbom.entryName(), sbom.bom());
            }
        });
        return ClaimedArtifactIndex.build(externalBoms, embeddedBySource,
                SbomUtils.normalizeAlgorithm(messageDigest.getAlgorithm()));
    }

    /**
     * Scans an artifact's JAR file directly for bundled (shaded) dependencies.
     */
    private void detectBundledDepsInArtifactFile(Artifact artifact, AssemblyComponentsBuilder.Entry copy,
            AssemblyComponentsBuilder content) {
        File file = artifact.getFile();
        if (file == null) {
            return;
        }
        registerBundled(copy.id(), BundledArtifactScanner.bundledNonOwner(file.toPath(), copy.artifactId()), content);
    }

    /**
     * Scans a hash-identified nested JAR for bundled (shaded) dependencies
     * by reading its pom.properties via the parent ZIP.
     */
    private void detectBundledDependencies(FileEntry archiveEntry, ZipFile parentZip,
            Map<String, List<String>> hashToZipEntryNames,
            AssemblyComponentsBuilder.Entry owner, AssemblyComponentsBuilder content) {
        if (archiveEntry.hash() == null) {
            return;
        }
        List<String> zipEntryNames = hashToZipEntryNames.get(archiveEntry.hash());
        if (zipEntryNames == null) {
            return;
        }
        ZipEntry nested = parentZip.getEntry(zipEntryNames.get(0));
        if (nested == null) {
            return;
        }
        try (InputStream is = parentZip.getInputStream(nested)) {
            registerBundled(owner.id(), BundledArtifactScanner.bundledNonOwner(is, owner.artifactId()), content);
        } catch (IOException e) {
            log.debug("Could not scan nested JAR {} for bundled dependencies",
                    zipEntryNames.get(0), e);
        }
    }

    /**
     * Registers already-read descriptors' non-owner entries as bundled nested
     * components, reusing the shared {@link BundledArtifactScanner} filter.
     */
    private static void registerBundledDependencies(AssemblyComponentsBuilder.Entry owner, List<Properties> allProps,
            AssemblyComponentsBuilder content) {
        registerBundled(owner.id(), BundledArtifactScanner.nonOwner(allProps, owner.artifactId()), content);
    }

    /**
     * Nests the bundled artifacts under the copy of their owner that bundles
     * them. Each becomes a copy of its own, with no file and unknown
     * dependencies.
     *
     * @param owner the id of the owner's copy
     * @param bundled the coordinates of the bundled artifacts
     * @param content the builder to record them in
     */
    private static void registerBundled(ComponentId owner, List<ArtifactCoords> bundled,
            AssemblyComponentsBuilder content) {
        for (ArtifactCoords coords : bundled) {
            // Coordinates come verbatim from the bundled artifact's own
            // pom.properties, however the owner was identified.
            content.addNestedEntry(owner, coords, null, null, Identification.pomProperties(), false);
        }
    }

    /**
     * Matches artifactIds from pom.properties entries against a JAR
     * filename to find the owner. Returns the single best match, or
     * {@code null} if the result is ambiguous (zero or multiple
     * equally-long matches).
     */
    private static Properties resolveOwnerByFilename(List<Properties> allProps,
            String fileName) {
        List<Properties> matching = new ArrayList<>();
        for (Properties p : allProps) {
            String aId = p.getProperty("artifactId");
            if (aId != null && fileName.contains(aId)) {
                matching.add(p);
            }
        }
        if (matching.size() > 1) {
            Properties best = null;
            int maxLen = 0;
            boolean unique = true;
            for (Properties p : matching) {
                int len = p.getProperty("artifactId").length();
                if (len > maxLen) {
                    maxLen = len;
                    best = p;
                    unique = true;
                } else if (len == maxLen) {
                    unique = false;
                }
            }
            return unique ? best : null;
        }
        return matching.size() == 1 ? matching.get(0) : null;
    }

    /**
     * Records all pom.properties entries as file-nested artifacts.
     */
    private static void recordAllAsFileNested(FileEntry archiveEntry, List<Properties> allProps,
            AssemblyComponentsBuilder content) {
        for (Properties p : allProps) {
            String gId = p.getProperty("groupId");
            String aId = p.getProperty("artifactId");
            String ver = p.getProperty("version");
            if (gId != null && aId != null && ver != null) {
                content.addFileNestedArtifact(archiveEntry.archivePath(),
                        ArtifactCoords.of(gId, aId, ver));
            }
        }
    }

    /**
     * Reads all pom.properties entries directly from a ZIP file.
     */
    private static List<Properties> readPomPropertiesFromZip(ZipFile zf) throws IOException {
        List<Properties> result = new ArrayList<>();
        Enumeration<? extends ZipEntry> entries = zf.entries();
        while (entries.hasMoreElements()) {
            ZipEntry ze = entries.nextElement();
            if (ze.getName().startsWith("META-INF/maven/")
                    && ze.getName().endsWith("/pom.properties")) {
                Properties props = new Properties();
                try (InputStream is = zf.getInputStream(ze)) {
                    props.load(is);
                }
                result.add(props);
            }
        }
        return result;
    }

    /**
     * Attempts to identify a nested JAR by reading embedded pom.properties.
     *
     * <p>
     * When a JAR contains multiple pom.properties (shaded/fat JAR), the
     * method attempts to match the JAR filename against the artifactIds.
     * If exactly one artifactId matches, that entry is used as the owner
     * and the remaining entries are registered as bundled nested components.
     * </p>
     *
     * @return {@code true} if the artifact was positively identified
     */
    private boolean tryIdentifyFromPomProperties(FileEntry archiveEntry, ZipFile parentZip,
            Map<String, List<String>> hashToZipEntryNames,
            ComponentId parentId,
            Set<Artifact> matchedArtifacts,
            AssemblyComponentsBuilder content) {
        if (archiveEntry.hash() == null) {
            return false;
        }
        List<String> zipEntryNames = hashToZipEntryNames.get(archiveEntry.hash());
        if (zipEntryNames == null) {
            return false;
        }
        for (String zipEntryName : zipEntryNames) {
            List<Properties> allProps = readAllPomProperties(parentZip, zipEntryName);
            if (allProps.isEmpty()) {
                continue;
            }
            if (allProps.size() == 1) {
                return tryRegisterFromProps(allProps.get(0), archiveEntry,
                        parentId, matchedArtifacts, content, Identification.pomProperties()) != null;
            }
            // Shaded JAR: match the filename against artifactIds
            return resolveAndRegisterShadedOwner(allProps, archiveEntry, content,
                    zipEntryName,
                    props -> tryRegisterFromProps(props, archiveEntry,
                            parentId, matchedArtifacts, content,
                            Identification.pomPropertiesFilenameOwner()));
        }
        return false;
    }

    /**
     * Tries to register a nested artifact from the given pom.properties.
     *
     * @return the registered entry, or {@code null} if required properties
     *         are missing
     */
    private AssemblyComponentsBuilder.Entry tryRegisterFromProps(Properties pomProps,
            FileEntry archiveEntry,
            ComponentId parentId, Set<Artifact> matchedArtifacts,
            AssemblyComponentsBuilder content, Identification identification) {
        String gId = pomProps.getProperty("groupId");
        String aId = pomProps.getProperty("artifactId");
        String ver = pomProps.getProperty("version");
        if (gId == null || aId == null || ver == null) {
            return null;
        }
        Artifact nested = new DefaultArtifact(
                gId, aId, ver, "compile", JAR, null,
                new DefaultArtifactHandler(JAR));
        return registerNestedArtifact(nested, archiveEntry, parentId, matchedArtifacts, content, identification);
    }

    /**
     * Records a jar identified inside an unpacked parent as a copy nested
     * under the parent's copy.
     *
     * <p>
     * The parent's build-time resolution is not known (its published POM may
     * differ from the one its build used), so the copy's dependencies are
     * unknown; the parent's own SBOM, when it has one, supplies them when it
     * is merged.
     * </p>
     *
     * @param parentId the id of the parent's copy
     * @return the nested entry
     */
    private AssemblyComponentsBuilder.Entry registerNestedArtifact(Artifact artifact, FileEntry archiveEntry,
            ComponentId parentId, Set<Artifact> matchedArtifacts,
            AssemblyComponentsBuilder content, Identification identification) {
        matchedArtifacts.add(artifact);
        return content.addNestedEntry(parentId, MavenArtifactCoords.of(artifact), archiveEntry.archivePath(),
                archiveEntry.hash(), identification, false);
    }

    /**
     * Reads all pom.properties entries from a nested JAR entry.
     */
    private static List<Properties> readAllPomProperties(ZipFile outerZip, String entryName) {
        ZipEntry entry = outerZip.getEntry(entryName);
        if (entry == null) {
            return List.of();
        }
        List<Properties> result = new ArrayList<>();
        try (InputStream is = outerZip.getInputStream(entry);
                ZipInputStream zis = new ZipInputStream(is)) {
            ZipEntry ze;
            while ((ze = zis.getNextEntry()) != null) {
                if (ze.getName().startsWith("META-INF/maven/")
                        && ze.getName().endsWith("/pom.properties")) {
                    Properties props = new Properties();
                    props.load(zis);
                    result.add(props);
                }
            }
        } catch (IOException e) {
            log.debug("Failed to parse pom.properties from nested JAR {}", entryName, e);
        }
        return result;
    }

    /**
     * Builds a hash-to-artifact map for the given artifact's dependencies.
     */
    private Map<String, Artifact> buildNestedArtifactHashMap(Artifact artifact) {
        ArtifactCoords coords = MavenArtifactCoords.of(artifact);
        MavenProject module = reactorModuleIndex.get(coords);
        if (module != null && module.getArtifacts() != null) {
            return buildHashMapFromArtifacts(module.getArtifacts());
        }
        return buildHashMapFromEffectiveModel(artifact);
    }

    /**
     * Builds a hash-to-artifact map from pre-resolved Maven artifacts.
     */
    private Map<String, Artifact> buildHashMapFromArtifacts(Set<Artifact> artifacts) {
        Map<String, Artifact> map = new HashMap<>(artifacts.size());
        for (Artifact a : artifacts) {
            String hash = hashIndex.hashOf(a);
            if (hash != null) {
                map.put(hash, a);
            }
        }
        return map;
    }

    private static final Set<String> EXCLUDED_SCOPES = Set.of("test", "provided", "system");

    /**
     * Resolves dependencies from an artifact's effective POM and builds
     * a hash-to-artifact map. Only compile and runtime scoped dependencies
     * are included; test, provided, and system scopes are excluded.
     */
    private Map<String, Artifact> buildHashMapFromEffectiveModel(Artifact artifact) {
        Model model = effectiveModelResolver.resolveEffectiveModel(
                artifact.getGroupId(), artifact.getArtifactId(), artifact.getVersion());
        if (model == null || model.getDependencies() == null) {
            return Map.of();
        }

        Map<String, Artifact> map = new HashMap<>();
        for (org.apache.maven.model.Dependency dep : model.getDependencies()) {
            String scope = dep.getScope();
            if (scope == null || !EXCLUDED_SCOPES.contains(scope)) {
                resolveAndHashDependency(dep, map);
            }
        }
        return map;
    }

    /**
     * Resolves a single dependency's artifact and adds it to the hash map.
     */
    private void resolveAndHashDependency(org.apache.maven.model.Dependency dep,
            Map<String, Artifact> map) {
        try {
            org.eclipse.aether.artifact.DefaultArtifact aetherArtifact = SbomUtils.toAetherArtifact(
                    dep.getGroupId(), dep.getArtifactId(), dep.getVersion(),
                    dep.getType(), dep.getClassifier());
            ArtifactRequest request = new ArtifactRequest(
                    aetherArtifact, project.getRemoteProjectRepositories(), null);
            ArtifactResult result = repoSystem.resolveArtifact(
                    session.getRepositorySession(), request);
            File file = result.getArtifact().getFile();
            if (file != null && file.isFile()) {
                Artifact mavenArtifact = new DefaultArtifact(
                        dep.getGroupId(), dep.getArtifactId(), dep.getVersion(),
                        dep.getScope() != null ? dep.getScope() : "compile",
                        dep.getType() != null ? dep.getType() : JAR,
                        dep.getClassifier(),
                        new DefaultArtifactHandler(
                                dep.getType() != null ? dep.getType() : JAR));
                mavenArtifact.setFile(file);
                String hash = hashIndex.hashOf(mavenArtifact);
                if (hash != null) {
                    map.put(hash, mavenArtifact);
                }
            }
        } catch (Exception e) {
            log.debug("Failed to resolve dependency {}:{}:{}",
                    dep.getGroupId(), dep.getArtifactId(), dep.getVersion(), e);
        }
    }

    // ---- External SBOM matching ----

    /**
     * Matches unmatched archive entries against components from external
     * SBOMs by content hash. Matched entries are removed from
     * {@code unmatchedByPath} and their archive path is recorded as
     * an {@link Occurrence} on the external component so the file
     * remains traceable in the final BOM.
     *
     * <p>
     * This enables non-Maven artifacts (e.g. npm packages) to be
     * identified when an external SBOM with matching hashes is provided.
     * Maven-identified artifacts take precedence — this method only
     * processes entries that were not matched by the Maven hash index.
     * </p>
     *
     * <p>
     * A {@code pkg:maven} claim is cross-checked against the jar's own
     * pom.properties ({@link ClaimedArtifactIndex#checkDescriptors}):
     * </p>
     * <ul>
     * <li>a descriptor with the claimed groupId:artifactId but another version
     * rejects the claim; the entry stays unmatched for the later steps and the
     * component is reported by {@link #rejectedExternalComponents()};</li>
     * <li>descriptors other than the owner's that the component does not list
     * among its nested components are added to them as bundled artifacts;</li>
     * <li>when {@code identityEvidence} is on, a component or nested entry
     * whose coordinates a descriptor declares exactly, and that has no purl
     * identity of its own, gets {@code manifest-analysis} 1.0.</li>
     * </ul>
     */
    private void matchAgainstExternalSboms(Map<String, FileEntry> unmatchedByPath) {
        // Collect all archive paths per matched component before mutating
        Map<Component, List<String>> matchedPaths = new HashMap<>();
        Set<Component> confirmed = new HashSet<>();
        Map<Component, List<ArtifactCoords>> descriptorsByComponent = new HashMap<>();
        Set<Component> rejected = Collections.newSetFromMap(new IdentityHashMap<>());
        var it = unmatchedByPath.entrySet().iterator();
        while (it.hasNext()) {
            var entry = it.next();
            Optional<Component> component = claimedArtifacts.configuredComponent(entry.getValue().hash());
            if (component.isEmpty()) {
                continue;
            }
            ArtifactCoords claimed = ClaimedArtifactIndex.mavenCoordsOf(component.get().getPurl());
            if (claimed != null) {
                // a Maven claim is cross-checked against the jar's own pom.properties
                List<ArtifactCoords> descriptors = descriptorCoords(readTopLevelDescriptors(entry.getValue()));
                ClaimedArtifactIndex.DescriptorCheck check = ClaimedArtifactIndex.checkDescriptors(
                        claimed, descriptors);
                if (check == ClaimedArtifactIndex.DescriptorCheck.VERSION_MISMATCH) {
                    log.warn("External SBOM claims {} for {} but its pom.properties declares another version;"
                            + " not using the SBOM claim", claimed, entry.getKey());
                    rejected.add(component.get());
                    continue;
                }
                if (check == ClaimedArtifactIndex.DescriptorCheck.CONFIRMED) {
                    confirmed.add(component.get());
                }
                descriptorsByComponent.computeIfAbsent(component.get(), k -> new ArrayList<>())
                        .addAll(descriptors);
            }
            matchedPaths.computeIfAbsent(component.get(), k -> new ArrayList<>())
                    .add(entry.getKey());
            it.remove();
        }
        // A component accepted for another entry is still merged
        rejected.removeAll(matchedPaths.keySet());
        rejectedExternalComponents = rejected;
        Set<Component> matchedComponents = Collections.newSetFromMap(new IdentityHashMap<>());
        matchedComponents.addAll(matchedPaths.keySet());
        matchedExternalComponents = matchedComponents;
        // Replace stale occurrences with the collected archive paths
        for (var matched : matchedPaths.entrySet()) {
            setOccurrences(matched.getKey(), matched.getValue());
        }
        // Descriptors of artifacts bundled in a claimed jar that its external
        // component does not list are added as nested components
        descriptorsByComponent.forEach(ArchiveAnalyzer::addUnlistedBundledDescriptors);
        // A claim the jar's own pom.properties confirm gets that as this tool's
        // identity evidence, unless the external SBOM recorded a purl identity;
        // so do the claim's nested entries (e.g. dependencies bundled in a
        // shaded jar) whose coordinates one of the jar's descriptors declares exactly
        if (identityEvidence) {
            for (Component component : confirmed) {
                addManifestIdentityIfAbsent(component);
            }
            descriptorsByComponent
                    .forEach((component, descriptors) -> confirmNestedByDescriptors(component.getComponents(), descriptors));
        }
    }

    /**
     * Nests under an external SBOM's component the artifacts its jar bundles (as declared
     * by the jar's {@code pom.properties}) that the component does not list yet.
     *
     * @param component an external component claiming a jar, modified in place
     * @param descriptors the coordinates the jar's descriptors declare
     */
    private static void addUnlistedBundledDescriptors(Component component, List<ArtifactCoords> descriptors) {
        ArtifactCoords owner = ClaimedArtifactIndex.mavenCoordsOf(component.getPurl());
        Set<String> listed = new HashSet<>();
        if (component.getComponents() != null) {
            for (Component child : component.getComponents()) {
                ArtifactCoords coords = ClaimedArtifactIndex.mavenCoordsOf(child.getPurl());
                if (coords != null) {
                    listed.add(coords.toGav());
                }
            }
        }
        for (ArtifactCoords bundled : bundledBesides(descriptors, owner)) {
            if (!listed.add(bundled.toGav())) {
                continue;
            }
            Component child = new Component();
            child.setType(Component.Type.LIBRARY);
            child.setGroup(bundled.groupId());
            child.setName(bundled.artifactId());
            child.setVersion(bundled.version());
            String purl = bundled.toPurl().toString();
            child.setPurl(purl);
            child.setBomRef(purl);
            component.addComponent(child);
        }
    }

    /**
     * Gives nested components whose coordinates one of the jar's descriptors declares
     * exactly this tool's {@code pom.properties} identity, at any depth.
     *
     * @param nested the nested components, possibly {@code null}
     * @param descriptors the coordinates the jar's descriptors declare
     */
    private static void confirmNestedByDescriptors(List<Component> nested, List<ArtifactCoords> descriptors) {
        if (nested == null || descriptors.isEmpty()) {
            return;
        }
        for (Component child : nested) {
            ArtifactCoords coords = ClaimedArtifactIndex.mavenCoordsOf(child.getPurl());
            if (coords != null && ClaimedArtifactIndex.checkDescriptors(coords,
                    descriptors) == ClaimedArtifactIndex.DescriptorCheck.CONFIRMED) {
                addManifestIdentityIfAbsent(child);
            }
            confirmNestedByDescriptors(child.getComponents(), descriptors);
        }
    }

    /**
     * Adds a {@code pom.properties} purl identity unless the component already has a purl identity.
     *
     * @param component the component, modified in place
     */
    private static void addManifestIdentityIfAbsent(Component component) {
        if (hasPurlIdentity(component)) {
            return;
        }
        if (component.getEvidence() == null) {
            component.setEvidence(new Evidence());
        }
        List<Identity> identities = component.getEvidence().getIdentities() == null
                ? new ArrayList<>()
                : new ArrayList<>(component.getEvidence().getIdentities());
        identities.add(BomRenderer.toIdentity(Identification.pomProperties()));
        component.getEvidence().setIdentities(identities);
    }

    /**
     * Whether a component carries identity evidence for its purl.
     *
     * @param component the component
     * @return {@code true} if it has a purl identity
     */
    private static boolean hasPurlIdentity(Component component) {
        Evidence evidence = component.getEvidence();
        return evidence != null && evidence.getIdentities() != null
                && evidence.getIdentities().stream().anyMatch(i -> i.getField() == Identity.Field.PURL);
    }

    /**
     * Replaces a component's occurrences with the archive paths it was matched at.
     *
     * @param component the component, modified in place
     * @param archivePaths the matched paths
     */
    private static void setOccurrences(Component component, List<String> archivePaths) {
        Evidence evidence = component.getEvidence();
        if (evidence == null) {
            evidence = new Evidence();
            component.setEvidence(evidence);
        }
        List<Occurrence> occurrences = new ArrayList<>(archivePaths.size());
        for (String path : archivePaths) {
            Occurrence occ = new Occurrence();
            occ.setLocation(path);
            occurrences.add(occ);
        }
        evidence.setOccurrences(occurrences);
    }

    /**
     * Selects, from the embedded SBOMs collected up front, those of artifacts
     * present in the archive and records them in the content to be merged,
     * with the artifact as the parent.
     *
     * <p>
     * Artifacts are visited in {@link #allArtifacts()} order; when several
     * artifacts share one file, the first one present in the archive owns its
     * SBOMs.
     * </p>
     */
    private void detectSbomsInArtifactJars(AssemblyComponentsBuilder content,
            Set<String> detectedSbomPaths, Map<File, List<NamedSbom>> embeddedSboms) {
        // The copy an SBOM inside an artifact's file is merged under: the first
        // top-level copy, which keeps the plain bom-ref, else the first nested
        // one (an artifact shipped only inside an unpacked archive).
        Map<ArtifactCoords, AssemblyComponentsBuilder.Entry> firstCopies = new HashMap<>();
        for (AssemblyComponentsBuilder.MavenEntry entry : content.mavenEntries()) {
            firstCopies.putIfAbsent(entry.artifactId(), entry);
        }
        for (AssemblyComponentsBuilder.NestedMavenEntry entry : content.nestedEntries()) {
            if (entry.archivePath() != null) {
                firstCopies.putIfAbsent(entry.artifactId(), entry);
            }
        }
        Set<ArtifactCoords> knownCoords = content.collectKnownArtifactCoords();
        Set<File> scannedFiles = new HashSet<>();
        for (Artifact artifact : allArtifacts()) {
            ArtifactCoords coords = MavenArtifactCoords.of(artifact);
            if (!knownCoords.contains(coords)) {
                continue;
            }
            File file = artifact.getFile();
            if (file == null || !file.isFile() || !hasZipBasedExtension(file.getName())) {
                continue;
            }
            if (!scannedFiles.add(file)) {
                continue;
            }
            AssemblyComponentsBuilder.Entry copy = firstCopies.get(coords);
            String parentArchivePath = copy == null || copy.archivePath() == null ? "" : copy.archivePath();
            recordDiscoveredSboms(embeddedSboms.getOrDefault(file, List.of()), copy == null ? null : copy.id(),
                    content, parentArchivePath, detectedSbomPaths);
        }
    }

    /**
     * Records an artifact's embedded SBOMs to be merged under it.
     */
    private static void recordDiscoveredSboms(List<NamedSbom> sboms, ComponentId owner,
            AssemblyComponentsBuilder content, String parentArchivePath,
            Set<String> detectedSbomPaths) {
        for (NamedSbom sbom : sboms) {
            content.addDiscoveredSbom(new DiscoveredSbom(sbom.entryName(), sbom.bom(), owner));
            detectedSbomPaths.add(parentArchivePath + sbom.entryName());
        }
    }

    /**
     * Reads the CycloneDX SBOMs inside a ZIP-based file, preferring the JSON
     * variant when JSON and XML share a stem. Unreadable files and
     * unparsable SBOMs are skipped.
     */
    private static List<NamedSbom> parseSbomsInZip(File zipFile) {
        List<NamedSbom> result = new ArrayList<>();
        Set<String> processedStems = new HashSet<>();
        try (ZipFile zf = new ZipFile(zipFile)) {
            List<String> sbomEntryNames = new ArrayList<>();
            Enumeration<? extends ZipEntry> entries = zf.entries();
            while (entries.hasMoreElements()) {
                ZipEntry ze = entries.nextElement();
                if (!ze.isDirectory() && BomReader.isSbomFile(ze.getName())) {
                    sbomEntryNames.add(ze.getName());
                }
            }
            sbomEntryNames.sort(JSON_FIRST_SBOM_ORDER);
            for (String entryName : sbomEntryNames) {
                String stem = BomReader.sbomStem(entryName);
                if (!processedStems.add(stem)) {
                    continue;
                }
                try (InputStream is = zf.getInputStream(zf.getEntry(entryName))) {
                    Bom parsedBom = BomReader.readBom(is);
                    if (parsedBom != null) {
                        result.add(new NamedSbom(entryName, parsedBom));
                    }
                }
            }
        } catch (IOException e) {
            log.debug("Could not scan {} for embedded SBOMs", zipFile, e);
        }
        return result;
    }

    /**
     * Private mutable builder for the neutral {@link AssemblyComponents} model.
     * It accumulates the analyzer's classified detections (matched Maven
     * artifacts, nested artifacts inside unpacked archives, unmatched files,
     * discovered embedded SBOMs) plus Aether dependency side-data, and
     * assembles them into an immutable {@link AssemblyComponents} via
     * {@link #build()}.
     */
    private static class AssemblyComponentsBuilder {

        /**
         * One identified copy of a Maven artifact: a top-level
         * {@link MavenEntry} or a {@link NestedMavenEntry}. Its id becomes the
         * built component's {@link AssemblyComponent#id() id}, and other
         * entries nest under it by that id, so a copy's children stay with
         * that copy even when the same artifact ships more than once.
         */
        sealed interface Entry permits MavenEntry, NestedMavenEntry {

            /**
             * Returns the id of this copy.
             *
             * @return the id; never {@code null}
             */
            ComponentId id();

            /**
             * Returns the coordinates of the artifact this is a copy of.
             *
             * @return the coordinates; never {@code null}
             */
            ArtifactCoords artifactId();

            /**
             * Returns where this copy sits in the assembly.
             *
             * @return its archive path, or {@code null} for a copy with no
             *         file of its own (e.g. bundled in a shaded jar)
             */
            String archivePath();
        }

        /**
         * An archive entry identified as a Maven artifact.
         *
         * @param id the id of this copy
         * @param artifactId the artifact's coordinates
         * @param archivePath the copy's path in the archive
         * @param hash the copy's content hash
         * @param identification how the entry was identified, or {@code null}
         * @param dependenciesKnown whether the artifact's dependencies are
         *        resolved: {@code true} for a project dependency matched by
         *        Maven, {@code false} for a jar identified from its
         *        pom.properties, a found SBOM or a remote lookup
         */
        record MavenEntry(ComponentId id, ArtifactCoords artifactId, String archivePath, String hash,
                Identification identification, boolean dependenciesKnown) implements Entry {
        }

        /**
         * A Maven artifact found nested inside an unpacked parent archive
         * (e.g., a JAR inside an unpacked WAR), or bundled in a shaded jar.
         *
         * @param id the id of this copy
         * @param parent the id of the copy this one is nested in
         * @param artifactId the artifact's coordinates
         * @param archivePath the copy's path in the archive, or {@code null}
         *        for a copy bundled in a shaded jar
         * @param hash the copy's content hash, or {@code null} if unknown
         * @param identification how the entry was identified, or {@code null}
         * @param dependenciesKnown whether the artifact's dependencies are
         *        resolved; always {@code false} today: a copy nested in another
         *        archive is not described by the module's resolution
         */
        record NestedMavenEntry(ComponentId id, ComponentId parent, ArtifactCoords artifactId,
                String archivePath, String hash, Identification identification,
                boolean dependenciesKnown) implements Entry {
        }

        private final List<MavenEntry> mavenEntries = new ArrayList<>();
        private final List<NestedMavenEntry> nestedEntries = new ArrayList<>();
        private final List<FileEntry> unmatchedFiles = new ArrayList<>();
        // Maven artifacts discovered inside a file (e.g. via pom.properties in a
        // shaded/fat JAR that could not be positively identified), keyed by the
        // file's archive path so they nest under that file's component.
        private final Map<String, List<ArtifactCoords>> fileNestedByPath = new LinkedHashMap<>();
        private final List<DiscoveredSbom> discoveredSboms = new ArrayList<>();
        // Top-level copies of archives that only carried files into the
        // assembly (see markCarrier).
        private final Set<ComponentId> carriers = new HashSet<>();
        // Paths of the files each carrier brought that were not identified
        // while it was detected, in registration order.
        private final Map<ComponentId, List<String>> carriedPaths = new LinkedHashMap<>();
        // Whether built components carry their Identification.
        private final boolean identityEvidence;

        /**
         * Creates an empty builder.
         *
         * @param identityEvidence whether the built components carry their identification
         */
        AssemblyComponentsBuilder(boolean identityEvidence) {
            this.identityEvidence = identityEvidence;
        }

        /**
         * Returns the top-level Maven copies, in registration order.
         *
         * @return the live list of top-level entries
         */
        List<MavenEntry> mavenEntries() {
            return mavenEntries;
        }

        /**
         * Returns the nested Maven copies, in registration order.
         *
         * @return the live list of nested entries
         */
        List<NestedMavenEntry> nestedEntries() {
            return nestedEntries;
        }

        /**
         * Returns the files no artifact was identified for; they become file
         * components.
         *
         * @return the live list of unmatched files
         */
        List<FileEntry> unmatchedFiles() {
            return unmatchedFiles;
        }

        /**
         * Returns the module's copies: the first top-level copy of each
         * artifact whose dependencies are known, i.e. one matched against the
         * project's resolved artifacts. Run after the entries under unpacked
         * archives were moved out of the top level.
         *
         * @return the module's copies by coordinates
         */
        Map<ArtifactCoords, ComponentId> moduleCopies() {
            Map<ArtifactCoords, ComponentId> copies = new HashMap<>((int) (mavenEntries.size() / 0.75f) + 1);
            for (MavenEntry entry : mavenEntries) {
                if (entry.dependenciesKnown()) {
                    copies.putIfAbsent(entry.artifactId(), entry.id());
                }
            }
            return copies;
        }

        /**
         * Returns the artifacts bundled in unidentified files (e.g. shaded
         * into a jar no Maven artifact matched), by the file's archive path.
         *
         * @return the live map of bundled artifacts by file path
         */
        Map<String, List<ArtifactCoords>> fileNestedByPath() {
            return fileNestedByPath;
        }

        /**
         * Registers a top-level copy under a newly generated id.
         *
         * @param artifactId the artifact's coordinates
         * @param archivePath the copy's path in the archive
         * @param hash the copy's content hash
         * @param identification how the copy was identified, or {@code null}
         * @param dependenciesKnown whether the artifact's dependencies are resolved
         * @return the registered entry
         */
        MavenEntry addMavenEntry(ArtifactCoords artifactId, String archivePath, String hash,
                Identification identification, boolean dependenciesKnown) {
            MavenEntry entry = new MavenEntry(ComponentId.generate(), artifactId, archivePath, hash,
                    identification, dependenciesKnown);
            mavenEntries.add(entry);
            return entry;
        }

        /**
         * Registers a copy nested under the copy with id {@code parent}, under
         * a newly generated id.
         *
         * @param parent the id of the copy it is nested in
         * @param artifactId the artifact's coordinates
         * @param archivePath the copy's path in the archive, or {@code null}
         *        for a copy bundled in a shaded jar
         * @param hash the copy's content hash, or {@code null} if unknown
         * @param identification how the copy was identified, or {@code null}
         * @param dependenciesKnown whether the artifact's dependencies are resolved
         * @return the registered entry
         */
        NestedMavenEntry addNestedEntry(ComponentId parent, ArtifactCoords artifactId, String archivePath,
                String hash, Identification identification, boolean dependenciesKnown) {
            return addNestedEntry(new NestedMavenEntry(ComponentId.generate(), parent, artifactId, archivePath, hash,
                    identification, dependenciesKnown));
        }

        /**
         * Registers a nested copy whose id is already chosen, e.g. a top-level
         * entry moved under the unpacked archive it sits in.
         *
         * @param entry the entry to register
         * @return the registered entry
         */
        NestedMavenEntry addNestedEntry(NestedMavenEntry entry) {
            nestedEntries.add(entry);
            return entry;
        }

        /**
         * Marks a top-level copy as an archive that only carried files into
         * the assembly: its files were unpacked among others rather than into
         * a directory of its own, so the archive itself is not shipped. It is
         * built {@link PackageComponent#excluded() excluded}, and the copies
         * registered as nested in it are built at the top level instead, each
         * with a {@link DependencyEdge} from the carrier recording where it
         * came from.
         *
         * @param id the id of the top-level copy
         */
        void markCarrier(ComponentId id) {
            carriers.add(id);
        }

        /**
         * Records that a carrier brought the file at {@code archivePath}
         * without the file being identified at the time. Whatever top-level
         * component the file ends up as (a library identified later, e.g.
         * from its pom.properties, or a file component) gets a
         * {@link DependencyEdge} from the carrier.
         *
         * @param carrier the id of the carrier's top-level copy
         * @param archivePath the file's path in the archive
         */
        void addCarriedPath(ComponentId carrier, String archivePath) {
            carriedPaths.computeIfAbsent(carrier, k -> new ArrayList<>()).add(archivePath);
        }

        /**
         * Records a file no artifact was identified for.
         *
         * @param entry the file
         */
        void addUnmatchedFile(FileEntry entry) {
            unmatchedFiles.add(entry);
        }

        /**
         * Records an artifact bundled in an unidentified file.
         *
         * @param archivePath the archive path of the file
         * @param artifactId the bundled artifact
         */
        void addFileNestedArtifact(String archivePath, ArtifactCoords artifactId) {
            fileNestedByPath.computeIfAbsent(archivePath, k -> new ArrayList<>())
                    .add(artifactId);
        }

        /**
         * Returns the SBOMs found in the archive, with the copies they describe.
         *
         * @return the live list of discovered SBOMs
         */
        List<DiscoveredSbom> discoveredSboms() {
            return discoveredSboms;
        }

        /**
         * Records an SBOM found in the archive.
         *
         * @param sbom the SBOM and the copy it describes
         */
        void addDiscoveredSbom(DiscoveredSbom sbom) {
            discoveredSboms.add(sbom);
        }

        /**
         * Collects the coordinates of every identified copy, top-level,
         * nested or bundled in a file, so that only their artifacts are
         * searched for embedded SBOMs.
         *
         * @return the coordinates
         */
        Set<ArtifactCoords> collectKnownArtifactCoords() {
            Set<ArtifactCoords> ids = new HashSet<>(mavenEntries.size() + nestedEntries.size() + fileNestedByPath.size());
            for (MavenEntry e : mavenEntries) {
                ids.add(e.artifactId());
            }
            for (NestedMavenEntry e : nestedEntries) {
                ids.add(e.artifactId());
            }
            for (List<ArtifactCoords> nested : fileNestedByPath.values()) {
                ids.addAll(nested);
            }
            return ids;
        }

        /**
         * Assembles the accumulated detections into the neutral
         * {@link AssemblyComponents} model, preserving order and nesting so the
         * {@link BomRenderer} produces byte-identical output.
         *
         * <p>
         * Assembly rules:
         * </p>
         * <ul>
         * <li>each {@code MavenEntry} → a top-level {@link PackageComponent}</li>
         * <li>each {@code NestedMavenEntry} → a {@link PackageComponent} nested
         * under the copy its {@code parent} id names; containment is never a
         * {@link DependencyEdge}</li>
         * <li>a {@link #markCarrier carrier} → an
         * {@link PackageComponent#excluded() excluded} top-level
         * {@link PackageComponent}; it contains nothing, so the entries
         * registered as nested in it → top-level {@link PackageComponent}s,
         * each with a {@link DependencyEdge} from the carrier, and so does the
         * top-level component at each of its {@link #addCarriedPath carried
         * paths}</li>
         * <li>every built {@link PackageComponent} carries its entry's id</li>
         * <li>each file-nested artifact → a {@link PackageComponent} (no hash)
         * nested under the {@link FileComponent} at that path</li>
         * <li>each unmatched file → a top-level {@link FileComponent}</li>
         * <li>each discovered embedded SBOM → carried over verbatim</li>
         * </ul>
         *
         * <p>
         * The {@link #moduleCopies() module's copies} are not placed on the
         * model; the analyzer exposes them separately for {@link SbomGenerator}
         * to bind the module's dependency edges to.
         * </p>
         *
         * @return the assembled neutral model
         */
        AssemblyComponents build() {
            Map<ComponentId, List<NestedMavenEntry>> childrenByParent = new HashMap<>();
            for (NestedMavenEntry nested : nestedEntries) {
                childrenByParent.computeIfAbsent(nested.parent(), k -> new ArrayList<>(2)).add(nested);
            }
            List<AssemblyComponent> topLevel = new ArrayList<>(mavenEntries.size() + unmatchedFiles.size());
            // 1-2. Top-level PackageComponents (no licenses yet), each with the
            // copies nested under it.
            List<DependencyEdge> carrierEdges = new ArrayList<>();
            for (MavenEntry entry : mavenEntries) {
                if (carriers.contains(entry.id())) {
                    topLevel.add(new PackageComponent(entry.artifactId(), entry.archivePath(), entry.hash(),
                            List.of(), List.of(), entry.dependenciesKnown(),
                            identityEvidence ? entry.identification() : null, entry.id(), List.of(), true));
                    for (AssemblyComponent carried : buildNestedComponentsRecursively(entry.id(), childrenByParent)) {
                        topLevel.add(carried);
                        carrierEdges.add(new DependencyEdge(entry.id(), carried.id()));
                    }
                    continue;
                }
                topLevel.add(new PackageComponent(entry.artifactId(), entry.archivePath(), entry.hash(),
                        List.of(), buildNestedComponentsRecursively(entry.id(), childrenByParent),
                        entry.dependenciesKnown(), identityEvidence ? entry.identification() : null, entry.id()));
            }

            // 3. File components, with their file-nested artifacts.
            for (FileEntry fileEntry : unmatchedFiles) {
                List<ArtifactCoords> nestedCoords = fileNestedByPath
                        .getOrDefault(fileEntry.archivePath(), List.of());
                List<AssemblyComponent> nestedPkgs = new ArrayList<>(nestedCoords.size());
                // The owner could not be resolved, but each artifact's coordinates
                // were read verbatim from its own pom.properties. Their
                // dependencies were never resolved: unknown, not none.
                for (ArtifactCoords coords : nestedCoords) {
                    nestedPkgs.add(PackageComponent.of(coords, null, null, false,
                            identityEvidence ? Identification.pomProperties() : null));
                }
                topLevel.add(new FileComponent(
                        fileEntry.archivePath(), fileEntry.hash(), nestedPkgs));
            }

            addCarriedPathEdges(topLevel, carrierEdges);

            AssemblyComponents model = new AssemblyComponents();
            for (AssemblyComponent comp : topLevel) {
                model.addComponent(comp);
            }
            for (DependencyEdge edge : carrierEdges) {
                model.addDependencyEdge(edge);
            }

            // 4. Discovered embedded SBOMs.
            for (DiscoveredSbom discovered : discoveredSboms) {
                model.addDiscoveredSbom(discovered);
            }

            return model;
        }

        /**
         * Adds an edge from each carrier to the top-level component at each
         * of its carried paths. A path no top-level component sits at (e.g. a
         * file an external SBOM claimed, or an SBOM file merged later) gets
         * no edge.
         *
         * @param topLevel the built top-level components
         * @param edges the edges to add to
         */
        private void addCarriedPathEdges(List<AssemblyComponent> topLevel, List<DependencyEdge> edges) {
            if (carriedPaths.isEmpty()) {
                return;
            }
            Map<String, ComponentId> byPath = new HashMap<>();
            for (AssemblyComponent comp : topLevel) {
                String path = comp instanceof PackageComponent pkg ? pkg.archivePath()
                        : comp instanceof FileComponent file ? file.archivePath() : null;
                if (path != null) {
                    byPath.putIfAbsent(path, comp.id());
                }
            }
            if (byPath.isEmpty()) {
                return;
            }
            for (Map.Entry<ComponentId, List<String>> e : carriedPaths.entrySet()) {
                for (String path : e.getValue()) {
                    ComponentId carried = byPath.get(path);
                    if (carried != null && !carried.equals(e.getKey())) {
                        edges.add(new DependencyEdge(e.getKey(), carried));
                    }
                }
            }
        }

        /**
         * Recursively builds nested {@link PackageComponent}s for a parent,
         * handling multi-level nesting (e.g. bundled deps within shaded JARs
         * that are themselves nested within WARs).
         *
         * <p>
         * Assumes an acyclic parent-child relationship: the detection pipeline
         * derives {@code childrenByParent} from filesystem artifacts, which
         * cannot form cycles. Each entry is built as its own component: the
         * same artifact bundled in a shaded jar (no file) and shipped as a file
         * under another parent are different instances. A circular
         * relationship would recurse without terminating; since children are
         * keyed by the parent copy's id, and every id is generated before its
         * children can name it, a cycle cannot be formed.
         * </p>
         *
         * @param parent the id of the copy whose children to build
         * @param childrenByParent the nested entries by their parent's id
         * @return the built children, an immutable empty list when there are
         *         none (no allocation for the common leaf case)
         */
        private List<AssemblyComponent> buildNestedComponentsRecursively(
                ComponentId parent,
                Map<ComponentId, List<NestedMavenEntry>> childrenByParent) {
            List<NestedMavenEntry> directChildren = childrenByParent.get(parent);
            if (directChildren == null) {
                return List.of();
            }
            List<AssemblyComponent> result = new ArrayList<>(directChildren.size());
            for (NestedMavenEntry child : directChildren) {
                result.add(new PackageComponent(
                        child.artifactId(), child.archivePath(), child.hash(),
                        List.of(), buildNestedComponentsRecursively(child.id(), childrenByParent),
                        child.dependenciesKnown(), identityEvidence ? child.identification() : null, child.id()));
            }
            return result;
        }
    }
}
