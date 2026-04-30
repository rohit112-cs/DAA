package frauddetection;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.Map;

/**
 * LAYER 2 — Hash Generation + Secure Lookup
 *
 * DSA concepts used:
 *   - Hashing (SHA-256 cryptographic hash)
 *   - HashMap — average O(1) insert and lookup
 *
 * Purpose:
 *   - Convert raw identity data into a fixed-length hash
 *   - Detect duplicate or reused identity records securely
 *     (original data never stored, only the hash)
 */
public class HashEngine {

    // ──────────────────────────────────────────────────────────────
    // Internal store: hash → original identifier label
    // This simulates a "seen before" database
    // Key   = SHA-256 hash (64-char hex string)
    // Value = label like "IDENTITY_001", "DEVICE_D42" etc.
    // ──────────────────────────────────────────────────────────────
    private final Map<String, String> hashStore = new HashMap<>();

    // ──────────────────────────────────────────────────────────────
    // Generate SHA-256 hash of any string
    // Time complexity: O(n) where n = input length
    // Output: 64-character lowercase hex string
    // ──────────────────────────────────────────────────────────────
    public String generateHash(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            // Convert byte array to hex string
            StringBuilder hexBuilder = new StringBuilder();
            for (byte b : hashBytes) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) hexBuilder.append('0'); // zero-pad single digits
                hexBuilder.append(hex);
            }
            return hexBuilder.toString();
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is guaranteed to exist in JDK — this will never happen
            throw new RuntimeException("SHA-256 algorithm not available", e);
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Register a new identity hash into the store
    // Returns false if this identity was already seen (duplicate!)
    // ──────────────────────────────────────────────────────────────
    public boolean registerIdentity(String identityData, String label) {
        String hash = generateHash(identityData);
        if (hashStore.containsKey(hash)) {
            System.out.printf("[HASH ENGINE] DUPLICATE DETECTED — '%s' matches existing record '%s'%n",
                    label, hashStore.get(hash));
            return false; // already exists
        }
        hashStore.put(hash, label);
        System.out.printf("[HASH ENGINE] Registered '%s' with hash: %s...%n",
                label, hash.substring(0, 16)); // print first 16 chars only
        return true;
    }

    // ──────────────────────────────────────────────────────────────
    // Check if a given identity data was already seen
    // ──────────────────────────────────────────────────────────────
    public boolean isDuplicate(String identityData) {
        String hash = generateHash(identityData);
        return hashStore.containsKey(hash);
    }

    // ──────────────────────────────────────────────────────────────
    // Get the label associated with a hash (if it exists)
    // ──────────────────────────────────────────────────────────────
    public String lookupIdentity(String identityData) {
        String hash = generateHash(identityData);
        return hashStore.getOrDefault(hash, null);
    }

    // Total registered identities
    public int getTotalRegistered() {
        return hashStore.size();
    }

    public void printHashStoreSummary() {
        System.out.println("\n===== HASH STORE SUMMARY =====");
        System.out.println("Total registered identities: " + hashStore.size());
        hashStore.forEach((hash, label) ->
                System.out.printf("  %-20s → %s...%n", label, hash.substring(0, 16)));
        System.out.println("==============================");
    }
}
