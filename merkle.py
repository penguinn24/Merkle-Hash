import hashlib
import sys
import os


def hash_file(filepath):
    """Read a file and return its SHA-1 hash as a hex string."""
    sha1 = hashlib.sha1()
    with open(filepath, "rb") as f:
        # Read in chunks to handle large files efficiently
        while chunk := f.read(8192):
            sha1.update(chunk)
    return sha1.hexdigest()


def hash_pair(hash_a, hash_b):
    """Combine two hash strings and return the SHA-1 hash of the combination."""
    combined = (hash_a + hash_b).encode()
    return hashlib.sha1(combined).hexdigest()


def build_merkle_tree(hashes):
    """
    Build the Merkle tree bottom-up from a list of leaf hashes.
    Returns the Top Hash (root).
    """
    if len(hashes) == 0:
        raise ValueError("No hashes provided.")

    # If only one file, its hash is the Top Hash
    if len(hashes) == 1:
        return hashes[0]

    current_level = hashes

    while len(current_level) > 1:
        next_level = []

        # If odd number of hashes, duplicate the last one
        if len(current_level) % 2 == 1:
            current_level.append(current_level[-1])

        # Pair up and hash each pair
        for i in range(0, len(current_level), 2):
            parent_hash = hash_pair(current_level[i], current_level[i + 1])
            next_level.append(parent_hash)

        current_level = next_level

    return current_level[0]


def compute_top_hash(filepaths):
    """Hash all files and build the Merkle tree. Returns the Top Hash."""
    print(f"\nHashing {len(filepaths)} file(s)...")
    leaf_hashes = []

    for path in filepaths:
        file_hash = hash_file(path)
        leaf_hashes.append(file_hash)
        print(f"  {os.path.basename(path):30s} -> {file_hash}")

    top_hash = build_merkle_tree(leaf_hashes)
    return top_hash


def demonstrate_tampering(filepaths):
    """
    Compute the Top Hash, modify one file, recompute, and show the difference.
    Restores the file to its original state afterward.
    """
    print("=" * 60)
    print("STEP 1: Computing original Top Hash")
    print("=" * 60)
    original_top_hash = compute_top_hash(filepaths)
    print(f"\n>>> Original Top Hash: {original_top_hash}\n")

    # Pick the first file to tamper with
    target_file = filepaths[0]
    print("=" * 60)
    print(f"STEP 2: Tampering with '{os.path.basename(target_file)}'")
    print("=" * 60)

    # Read original content
    with open(target_file, "rb") as f:
        original_content = f.read()

    # Write modified content (append a single byte)
    with open(target_file, "ab") as f:
        f.write(b"\x00")  # Add one null byte

    print(f"  -> Appended 1 byte to '{os.path.basename(target_file)}'")

    # Recompute after tampering
    print("\nRecomputing Top Hash after tampering...")
    tampered_top_hash = compute_top_hash(filepaths)
    print(f"\n>>> Tampered Top Hash: {tampered_top_hash}\n")

    # Restore original file
    with open(target_file, "wb") as f:
        f.write(original_content)
    print(f"(File '{os.path.basename(target_file)}' restored to original.)\n")

    # Final comparison
    print("=" * 60)
    print("INTEGRITY CHECK RESULT")
    print("=" * 60)
    print(f"  Original Top Hash : {original_top_hash}")
    print(f"  Tampered Top Hash : {tampered_top_hash}")
    if original_top_hash != tampered_top_hash:
        print("\n  [FAIL] Hashes DO NOT match — tampering detected!")
    else:
        print("\n  [PASS] Hashes match — no tampering detected.")


# ── Entry point ────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python merkle.py <file1> <file2> ... <fileN>")
        print("Example: python merkle.py a.txt b.txt c.txt d.txt")
        sys.exit(1)

    filepaths = sys.argv[1:]

    # Validate all files exist before starting
    missing = [p for p in filepaths if not os.path.isfile(p)]
    if missing:
        print("Error: The following files were not found:")
        for m in missing:
            print(f"  {m}")
        sys.exit(1)

    demonstrate_tampering(filepaths)