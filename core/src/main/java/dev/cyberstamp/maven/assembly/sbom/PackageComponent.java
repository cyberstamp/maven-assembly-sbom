package dev.cyberstamp.maven.assembly.sbom;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;

/**
 * A component identified by a {@link PackageRef} (Maven, npm, generic, ...).
 *
 * @param ref the package identity; never {@code null}
 * @param archivePath the path of this component within the assembly, or
 *        {@code null} if not located in an archive
 * @param hash the content hash, or {@code null}
 * @param licenses the attached licenses (defensively copied; {@code null}
 *        becomes empty)
 * @param nested the nested components (defensively copied; {@code null}
 *        becomes empty)
 * @param dependenciesKnown whether this component's dependencies are known
 *        (see {@link AssemblyComponent#dependenciesKnown()})
 * @param identification how this component's identity was determined, or
 *        {@code null} if not known, in which case no identity evidence is
 *        emitted for it
 * @param id the id of this copy (see {@link AssemblyComponent#id()});
 *        {@code null} gets a {@link ComponentId#generate() generated} one.
 *        Every {@code with*} copy keeps it.
 * @param properties the {@link ComponentProperty} values attached to this
 *        component, in order, each distinct {@code (name, value)} pair once
 *        (defensively copied, a repeated pair dropped after its first
 *        occurrence; {@code null} becomes empty). One name may carry several
 *        values.
 * @param excluded whether the component is not shipped: it is described
 *        (e.g. an archive whose contents were unpacked across the assembly)
 *        but none of its own bytes are present, so it is rendered with the
 *        CycloneDX scope {@code excluded}. Every {@code with*} copy keeps it.
 */
public record PackageComponent(PackageRef ref, String archivePath, String hash,
        List<LicenseInfo> licenses, List<AssemblyComponent> nested, boolean dependenciesKnown,
        Identification identification, ComponentId id, List<ComponentProperty> properties,
        boolean excluded)
        implements
            AssemblyComponent {

    /**
     * Requires a non-null {@code ref}, defensively copies the license,
     * nested and properties lists (a {@code null} list becomes empty),
     * dropping a repeated property, and generates an id when none is given.
     */
    public PackageComponent {
        Objects.requireNonNull(ref, "ref");
        licenses = licenses == null ? List.of() : List.copyOf(licenses);
        nested = nested == null ? List.of() : List.copyOf(nested);
        properties = properties == null ? List.of() : List.copyOf(new LinkedHashSet<>(properties));
        if (id == null) {
            id = ComponentId.generate();
        }
    }

    /**
     * Creates a shipped (not {@link #excluded()}) component.
     *
     * @param ref the package identity; never {@code null}
     * @param archivePath the path within the assembly, or {@code null}
     * @param hash the content hash, or {@code null}
     * @param licenses the attached licenses ({@code null} becomes empty)
     * @param nested the nested components ({@code null} becomes empty)
     * @param dependenciesKnown whether this component's dependencies are known
     * @param identification how this component was identified, or {@code null}
     * @param id the id of this copy, or {@code null} to generate one
     * @param properties the attached properties ({@code null} becomes empty)
     */
    public PackageComponent(PackageRef ref, String archivePath, String hash,
            List<LicenseInfo> licenses, List<AssemblyComponent> nested, boolean dependenciesKnown,
            Identification identification, ComponentId id, List<ComponentProperty> properties) {
        this(ref, archivePath, hash, licenses, nested, dependenciesKnown, identification, id, properties, false);
    }

    /**
     * Backward-compatible constructor with no {@link #properties()}.
     *
     * @param ref the package identity; never {@code null}
     * @param archivePath the path within the assembly, or {@code null}
     * @param hash the content hash, or {@code null}
     * @param licenses the attached licenses ({@code null} becomes empty)
     * @param nested the nested components ({@code null} becomes empty)
     * @param dependenciesKnown whether this component's dependencies are known
     * @param identification how this component was identified, or {@code null}
     * @param id the id of this copy, or {@code null} to generate one
     */
    public PackageComponent(PackageRef ref, String archivePath, String hash,
            List<LicenseInfo> licenses, List<AssemblyComponent> nested, boolean dependenciesKnown,
            Identification identification, ComponentId id) {
        this(ref, archivePath, hash, licenses, nested, dependenciesKnown, identification, id, List.of());
    }

    /**
     * Creates a package component with a {@link ComponentId#generate()
     * generated} id.
     *
     * @param ref the package identity; never {@code null}
     * @param archivePath the path within the assembly, or {@code null}
     * @param hash the content hash, or {@code null}
     * @param licenses the attached licenses ({@code null} becomes empty)
     * @param nested the nested components ({@code null} becomes empty)
     * @param dependenciesKnown whether this component's dependencies are known
     * @param identification how this component was identified, or {@code null}
     */
    public PackageComponent(PackageRef ref, String archivePath, String hash,
            List<LicenseInfo> licenses, List<AssemblyComponent> nested, boolean dependenciesKnown,
            Identification identification) {
        this(ref, archivePath, hash, licenses, nested, dependenciesKnown, identification, null);
    }

    /**
     * Backward-compatible constructor with no {@link #identification()}.
     *
     * @param ref the package identity; never {@code null}
     * @param archivePath the path within the assembly, or {@code null}
     * @param hash the content hash, or {@code null}
     * @param licenses the attached licenses ({@code null} becomes empty)
     * @param nested the nested components ({@code null} becomes empty)
     * @param dependenciesKnown whether this component's dependencies are known
     */
    public PackageComponent(PackageRef ref, String archivePath, String hash,
            List<LicenseInfo> licenses, List<AssemblyComponent> nested, boolean dependenciesKnown) {
        this(ref, archivePath, hash, licenses, nested, dependenciesKnown, null);
    }

    /**
     * Backward-compatible constructor that assumes the component's dependencies
     * are known.
     *
     * @param ref the package identity; never {@code null}
     * @param archivePath the path within the assembly, or {@code null}
     * @param hash the content hash, or {@code null}
     * @param licenses the attached licenses ({@code null} becomes empty)
     * @param nested the nested components ({@code null} becomes empty)
     */
    public PackageComponent(PackageRef ref, String archivePath, String hash,
            List<LicenseInfo> licenses, List<AssemblyComponent> nested) {
        this(ref, archivePath, hash, licenses, nested, true);
    }

    /**
     * Creates a package component with no licenses and no nested components
     * whose dependencies are assumed known.
     *
     * @param ref the package identity
     * @param archivePath the path within the assembly, or {@code null}
     * @param hash the content hash, or {@code null}
     * @return a new {@link PackageComponent}
     */
    public static PackageComponent of(PackageRef ref, String archivePath, String hash) {
        return new PackageComponent(ref, archivePath, hash, List.of(), List.of(), true);
    }

    /**
     * Creates a package component with no licenses and no nested components,
     * declaring whether its dependencies are known.
     *
     * @param ref the package identity
     * @param archivePath the path within the assembly, or {@code null}
     * @param hash the content hash, or {@code null}
     * @param dependenciesKnown whether this component's dependencies are known
     * @return a new {@link PackageComponent}
     */
    public static PackageComponent of(PackageRef ref, String archivePath, String hash,
            boolean dependenciesKnown) {
        return new PackageComponent(ref, archivePath, hash, List.of(), List.of(), dependenciesKnown);
    }

    /**
     * Creates a package component with no licenses and no nested components,
     * declaring whether its dependencies are known and how it was identified.
     *
     * @param ref the package identity
     * @param archivePath the path within the assembly, or {@code null}
     * @param hash the content hash, or {@code null}
     * @param dependenciesKnown whether this component's dependencies are known
     * @param identification how this component was identified, or {@code null}
     * @return a new {@link PackageComponent}
     */
    public static PackageComponent of(PackageRef ref, String archivePath, String hash,
            boolean dependenciesKnown, Identification identification) {
        return new PackageComponent(ref, archivePath, hash, List.of(), List.of(), dependenciesKnown,
                identification);
    }

    /**
     * Returns a copy of this component with the given licenses, preserving all
     * other attributes (including {@link #dependenciesKnown()},
     * {@link #identification()}, {@link #id()} and {@link #properties()}).
     *
     * @param licenses the licenses to attach
     * @return this component, or a copy with the given licenses
     */
    public PackageComponent withLicenses(List<LicenseInfo> licenses) {
        if (sameOrBothEmpty(licenses, this.licenses)) {
            return this;
        }
        return new PackageComponent(ref, archivePath, hash, licenses, nested, dependenciesKnown,
                identification, id, properties, excluded);
    }

    /**
     * Returns a copy of this component with the given nested components,
     * preserving all other attributes (including {@link #dependenciesKnown()},
     * {@link #identification()}, {@link #id()} and {@link #properties()}).
     *
     * @param nested the nested components
     * @return this component, or a copy with the given nested components
     */
    public PackageComponent withNested(List<AssemblyComponent> nested) {
        if (sameOrBothEmpty(nested, this.nested)) {
            return this;
        }
        return new PackageComponent(ref, archivePath, hash, licenses, nested, dependenciesKnown,
                identification, id, properties, excluded);
    }

    /**
     * Returns a copy of this component declaring whether its dependencies are
     * known, preserving all other attributes (including {@link #id()} and
     * {@link #properties()}).
     *
     * @param known whether this component's dependencies are known
     * @return this component, or a copy with the given flag
     */
    public PackageComponent withDependenciesKnown(boolean known) {
        if (known == dependenciesKnown) {
            return this;
        }
        return new PackageComponent(ref, archivePath, hash, licenses, nested, known, identification, id,
                properties, excluded);
    }

    /**
     * Returns a copy of this component with the given properties, preserving
     * all other attributes (including {@link #dependenciesKnown()},
     * {@link #identification()} and {@link #id()}).
     *
     * @param properties the properties to attach
     * @return this component, or a copy with the given properties
     */
    public PackageComponent withProperties(List<ComponentProperty> properties) {
        if (sameOrBothEmpty(properties, this.properties)) {
            return this;
        }
        return new PackageComponent(ref, archivePath, hash, licenses, nested, dependenciesKnown,
                identification, id, properties, excluded);
    }

    /**
     * Returns {@code true} when replacing {@code current} with {@code candidate}
     * would be a no-op: they are the same list instance, or both are empty
     * ({@code candidate} may be {@code null}). {@code current} is always a
     * non-null (possibly empty) list produced by the canonical constructor.
     *
     * @param candidate the replacement list, possibly {@code null}
     * @param current the current (non-null) list
     * @return {@code true} if replacing {@code current} with {@code candidate}
     *         would leave the component unchanged
     */
    private static boolean sameOrBothEmpty(List<?> candidate, List<?> current) {
        return candidate == current || ((candidate == null || candidate.isEmpty()) && current.isEmpty());
    }
}
