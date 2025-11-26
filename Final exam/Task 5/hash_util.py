#!/usr/bin/env python3
"""
Hash Utility - File Integrity Checker
Computes SHA-256, SHA-1, and MD5 hashes for file integrity verification
"""

import hashlib
import json
import sys
import os
from datetime import datetime

def compute_hashes(filename):
    """
    Compute SHA-256, SHA-1, and MD5 hashes for a given file.
    
    Args:
        filename: Path to the file to hash
        
    Returns:
        Dictionary containing hash values and metadata
    """
    if not os.path.exists(filename):
        print(f"Error: File '{filename}' not found!")
        sys.exit(1)
    
    # Initialize hash objects
    sha256_hash = hashlib.sha256()
    sha1_hash = hashlib.sha1()
    md5_hash = hashlib.md5()
    
    # Read file in chunks to handle large files efficiently
    try:
        with open(filename, 'rb') as f:
            # Read file in 4KB chunks
            while chunk := f.read(4096):
                sha256_hash.update(chunk)
                sha1_hash.update(chunk)
                md5_hash.update(chunk)
    except Exception as e:
        print(f"Error reading file: {e}")
        sys.exit(1)
    
    # Get file size
    file_size = os.path.getsize(filename)
    
    # Return hash values with metadata
    return {
        "filename": filename,
        "file_size": file_size,
        "timestamp": datetime.now().isoformat(),
        "sha256": sha256_hash.hexdigest(),
        "sha1": sha1_hash.hexdigest(),
        "md5": md5_hash.hexdigest()
    }

def save_hashes(hash_data, output_file="hashes.json"):
    """
    Save hash data to a JSON file.
    
    Args:
        hash_data: Dictionary containing hash values
        output_file: Output JSON filename
    """
    try:
        with open(output_file, 'w') as f:
            json.dump(hash_data, f, indent=4)
        print(f"\n✓ Hashes saved to {output_file}")
    except Exception as e:
        print(f"Error saving hashes: {e}")
        sys.exit(1)

def load_hashes(hash_file="hashes.json"):
    """
    Load previously saved hash data from JSON file.
    
    Args:
        hash_file: JSON file containing hash data
        
    Returns:
        Dictionary containing hash values
    """
    if not os.path.exists(hash_file):
        print(f"Error: Hash file '{hash_file}' not found!")
        sys.exit(1)
    
    try:
        with open(hash_file, 'r') as f:
            return json.load(f)
    except Exception as e:
        print(f"Error loading hash file: {e}")
        sys.exit(1)

def verify_integrity(filename, hash_file="hashes.json"):
    """
    Verify file integrity by comparing current hashes with stored hashes.
    
    Args:
        filename: File to verify
        hash_file: JSON file with stored hashes
        
    Returns:
        Boolean indicating if file is intact
    """
    print(f"\n{'='*60}")
    print("FILE INTEGRITY CHECK")
    print(f"{'='*60}")
    
    # Load stored hashes
    print(f"\n[1] Loading stored hashes from {hash_file}...")
    stored_data = load_hashes(hash_file)
    
    # Compute current hashes
    print(f"[2] Computing current hashes for {filename}...")
    current_data = compute_hashes(filename)
    
    # Compare hashes
    print(f"\n[3] Comparing hash values...\n")
    
    # Display comparison
    print(f"{'Hash Type':<15} {'Stored Hash':<64} {'Current Hash':<64} {'Status'}")
    print("-" * 150)
    
    sha256_match = stored_data['sha256'] == current_data['sha256']
    sha1_match = stored_data['sha1'] == current_data['sha1']
    md5_match = stored_data['md5'] == current_data['md5']
    
    # SHA-256
    status = "✓ MATCH" if sha256_match else "✗ MISMATCH"
    print(f"{'SHA-256':<15} {stored_data['sha256']:<64} {current_data['sha256']:<64} {status}")
    
    # SHA-1
    status = "✓ MATCH" if sha1_match else "✗ MISMATCH"
    print(f"{'SHA-1':<15} {stored_data['sha1']:<64} {current_data['sha1']:<64} {status}")
    
    # MD5
    status = "✓ MATCH" if md5_match else "✗ MISMATCH"
    print(f"{'MD5':<15} {stored_data['md5']:<64} {current_data['md5']:<64} {status}")
    
    print("-" * 150)
    
    # Overall result
    all_match = sha256_match and sha1_match and md5_match
    
    print(f"\n{'='*60}")
    if all_match:
        print("✓ INTEGRITY CHECK PASSED")
        print("File has NOT been modified.")
        print("All hash values match the stored baseline.")
    else:
        print("✗ INTEGRITY CHECK FAILED")
        print("⚠ WARNING: File has been TAMPERED with!")
        print("Hash values do NOT match the stored baseline.")
        print("The file content has been modified since the last hash computation.")
    print(f"{'='*60}\n")
    
    # Additional metadata comparison
    if stored_data['file_size'] != current_data['file_size']:
        print(f"⚠ File size changed: {stored_data['file_size']} → {current_data['file_size']} bytes")
    
    print(f"\nOriginal hash timestamp: {stored_data['timestamp']}")
    print(f"Current check timestamp:  {current_data['timestamp']}\n")
    
    return all_match

def display_hashes(hash_data):
    """
    Display hash values in a formatted manner.
    
    Args:
        hash_data: Dictionary containing hash values
    """
    print(f"\n{'='*60}")
    print("FILE HASH COMPUTATION RESULTS")
    print(f"{'='*60}")
    print(f"\nFilename:  {hash_data['filename']}")
    print(f"File Size: {hash_data['file_size']} bytes")
    print(f"Timestamp: {hash_data['timestamp']}")
    print(f"\n{'Hash Algorithm':<15} {'Hash Value'}")
    print("-" * 80)
    print(f"{'SHA-256':<15} {hash_data['sha256']}")
    print(f"{'SHA-1':<15} {hash_data['sha1']}")
    print(f"{'MD5':<15} {hash_data['md5']}")
    print("-" * 80)

def print_usage():
    """Print usage information."""
    print("\nHash Utility - File Integrity Checker")
    print("=" * 60)
    print("\nUsage:")
    print("  python3 hash_util.py compute <filename>")
    print("      - Compute hashes for a file and save to hashes.json")
    print("\n  python3 hash_util.py verify <filename>")
    print("      - Verify file integrity against stored hashes")
    print("\nExamples:")
    print("  python3 hash_util.py compute original.txt")
    print("  python3 hash_util.py verify original.txt")
    print()

def main():
    """Main function to handle command-line arguments."""
    
    if len(sys.argv) < 3:
        print_usage()
        sys.exit(1)
    
    command = sys.argv[1].lower()
    filename = sys.argv[2]
    
    if command == "compute":
        # Compute and save hashes
        print(f"\nComputing hashes for: {filename}")
        hash_data = compute_hashes(filename)
        display_hashes(hash_data)
        save_hashes(hash_data)
        
    elif command == "verify":
        # Verify file integrity
        verify_integrity(filename)
        
    else:
        print(f"Error: Unknown command '{command}'")
        print_usage()
        sys.exit(1)

if __name__ == "__main__":
    main()
