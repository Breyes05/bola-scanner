package bolascanner.scanner.check;

public enum CheckKind {
    /** GET one object by ID. */
    READ(false),
    /** GET a collection; does it include the owner's object? */
    LIST(false),
    /** PUT/PATCH the owner's object; did the change stick? */
    UPDATE(true),
    /** DELETE the owner's object; is it gone? */
    DELETE(true),
    /** POST a new child into the owner's parent object (e.g. a note into someone else's project). */
    CREATE(true);

    private final boolean write;

    CheckKind(boolean write) {
        this.write = write;
    }

    public boolean isWrite() {
        return write;
    }
}
