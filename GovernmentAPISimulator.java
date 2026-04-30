package frauddetection;

import java.util.HashMap;
import java.util.Map;

/**
 * LAYER 3 — Simulated Government API Verification
 *
 * Since real UIDAI / NSDL APIs are not accessible in this project,
 * we simulate them using a pre-loaded HashMap of known valid records.
 *
 * DSA concepts:
 *   - HashMap for O(1) key-value lookup
 *   - Enum for representing response types cleanly
 *
 * In production this would be replaced by HTTP calls to:
 *   - UIDAI API for Aadhaar
 *   - NSDL API for PAN
 *   - Parivahan API for DL
 */
public class GovernmentAPISimulator {

    // ──────────────────────────────────────────────────────────────
    // API Response object
    // ──────────────────────────────────────────────────────────────
    public enum VerificationStatus {
        VALID, INVALID, NAME_MISMATCH, FLAGGED, NOT_FOUND
    }

    public static class APIResponse {
        public final String documentNumber;
        public final VerificationStatus status;
        public final String message;
        public final double confidenceScore; // 0.0 to 1.0

        public APIResponse(String documentNumber, VerificationStatus status,
                           String message, double confidenceScore) {
            this.documentNumber = documentNumber;
            this.status = status;
            this.message = message;
            this.confidenceScore = confidenceScore;
        }

        @Override
        public String toString() {
            return String.format("[API] %s → %s (confidence: %.0f%%) — %s",
                    documentNumber, status, confidenceScore * 100, message);
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Simulated valid records database
    // In real system: these come from actual govt databases
    // ──────────────────────────────────────────────────────────────
    private final Map<String, String> aadhaarDB  = new HashMap<>();
    private final Map<String, String> panDB       = new HashMap<>();
    private final Map<String, String> dlDB        = new HashMap<>();
    private final Map<String, Boolean> flaggedIDs = new HashMap<>(); // known fraudsters

    public GovernmentAPISimulator() {
        // Seed with sample valid data (name → document number)
        aadhaarDB.put("234567890123", "Jatin Prakash");
        aadhaarDB.put("345678901234", "Rohit Pandey");
        aadhaarDB.put("456789012345", "Vansh Bora");
        aadhaarDB.put("567890123456", "Bhupesh Singh");
        aadhaarDB.put("111122223333", "FRAUDSTER_A"); // known bad actor

        panDB.put("ABCDE1234F", "Jatin Prakash");
        panDB.put("PQRST5678G", "Rohit Pandey");
        panDB.put("LMNOP9012H", "Vansh Bora");

        dlDB.put("DL-20190012345", "Jatin Prakash");
        dlDB.put("UP-20180054321", "Rohit Pandey");

        // Flag known fraudulent IDs
        flaggedIDs.put("111122223333", true);
    }

    // ──────────────────────────────────────────────────────────────
    // Simulate Aadhaar API call
    // ──────────────────────────────────────────────────────────────
    public APIResponse verifyAadhaar(String aadhaarNumber, String submittedName) {
        aadhaarNumber = aadhaarNumber.replaceAll("\\s+", "");

        // Check if flagged first
        if (flaggedIDs.getOrDefault(aadhaarNumber, false)) {
            return new APIResponse(aadhaarNumber, VerificationStatus.FLAGGED,
                    "This Aadhaar is flagged in fraud records", 0.0);
        }

        if (!aadhaarDB.containsKey(aadhaarNumber)) {
            return new APIResponse(aadhaarNumber, VerificationStatus.NOT_FOUND,
                    "Aadhaar not found in UIDAI database", 0.1);
        }

        String registeredName = aadhaarDB.get(aadhaarNumber);
        if (!registeredName.equalsIgnoreCase(submittedName.trim())) {
            return new APIResponse(aadhaarNumber, VerificationStatus.NAME_MISMATCH,
                    "Name mismatch: expected '" + registeredName + "'", 0.3);
        }

        return new APIResponse(aadhaarNumber, VerificationStatus.VALID,
                "Aadhaar verified against UIDAI", 0.95);
    }

    // ──────────────────────────────────────────────────────────────
    // Simulate PAN API call
    // ──────────────────────────────────────────────────────────────
    public APIResponse verifyPAN(String panNumber, String submittedName) {
        panNumber = panNumber.trim().toUpperCase();

        if (!panDB.containsKey(panNumber)) {
            return new APIResponse(panNumber, VerificationStatus.NOT_FOUND,
                    "PAN not found in NSDL database", 0.1);
        }

        String registeredName = panDB.get(panNumber);
        if (!registeredName.equalsIgnoreCase(submittedName.trim())) {
            return new APIResponse(panNumber, VerificationStatus.NAME_MISMATCH,
                    "Name mismatch: expected '" + registeredName + "'", 0.3);
        }

        return new APIResponse(panNumber, VerificationStatus.VALID,
                "PAN verified against NSDL", 0.95);
    }

    // ──────────────────────────────────────────────────────────────
    // Simulate DL API call
    // ──────────────────────────────────────────────────────────────
    public APIResponse verifyDL(String dlNumber, String submittedName) {
        dlNumber = dlNumber.trim().toUpperCase();

        if (!dlDB.containsKey(dlNumber)) {
            return new APIResponse(dlNumber, VerificationStatus.NOT_FOUND,
                    "DL not found in Parivahan database", 0.1);
        }

        String registeredName = dlDB.get(dlNumber);
        if (!registeredName.equalsIgnoreCase(submittedName.trim())) {
            return new APIResponse(dlNumber, VerificationStatus.NAME_MISMATCH,
                    "Name mismatch: expected '" + registeredName + "'", 0.3);
        }

        return new APIResponse(dlNumber, VerificationStatus.VALID,
                "DL verified against Parivahan portal", 0.95);
    }
}
