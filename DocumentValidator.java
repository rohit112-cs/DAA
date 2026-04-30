package frauddetection;

/**
 * LAYER 1 — Structural Validation
 *
 * DSA concepts used:
 *   - String matching / regex pattern validation
 *   - Verhoeff checksum algorithm (table-based lookup, O(n) time)
 *
 * Documents validated:
 *   - PAN  : format ABCDE1234F  (5 letters + 4 digits + 1 letter)
 *   - Aadhaar : 12-digit number + Verhoeff checksum
 *   - DL   : basic alphanumeric format check
 */
public class DocumentValidator {

    // ──────────────────────────────────────────────────────────────
    // Verhoeff algorithm tables (standard, do not modify)
    // ──────────────────────────────────────────────────────────────

    // Multiplication table d
    private static final int[][] D = {
        {0,1,2,3,4,5,6,7,8,9},
        {1,2,3,4,0,6,7,8,9,5},
        {2,3,4,0,1,7,8,9,5,6},
        {3,4,0,1,2,8,9,5,6,7},
        {4,0,1,2,3,9,5,6,7,8},
        {5,9,8,7,6,0,4,3,2,1},
        {6,5,9,8,7,1,0,4,3,2},
        {7,6,5,9,8,2,1,0,4,3},
        {8,7,6,5,9,3,2,1,0,4},
        {9,8,7,6,5,4,3,2,1,0}
    };

    // Permutation table p
    private static final int[][] P = {
        {0,1,2,3,4,5,6,7,8,9},
        {1,5,7,6,2,8,3,0,9,4},
        {5,8,0,3,7,9,6,1,4,2},
        {8,9,1,6,0,4,3,5,2,7},
        {9,4,5,3,1,2,6,8,7,0},
        {4,2,8,6,5,7,3,9,0,1},
        {2,7,9,3,8,0,6,4,1,5},
        {7,0,4,6,9,1,3,2,5,8}
    };

    // Inverse table inv
    private static final int[] INV = {0,4,3,2,1,5,6,7,8,9};

    // ──────────────────────────────────────────────────────────────
    // PAN Validation
    // Format: ABCDE1234F  → 5 uppercase letters, 4 digits, 1 uppercase letter
    // Time complexity: O(n) where n = length of string (regex match)
    // ──────────────────────────────────────────────────────────────
    public static boolean validatePAN(String pan) {
        if (pan == null || pan.isEmpty()) return false;
        // Trim and uppercase before checking
        pan = pan.trim().toUpperCase();
        return pan.matches("[A-Z]{5}[0-9]{4}[A-Z]{1}");
    }

    // ──────────────────────────────────────────────────────────────
    // Aadhaar Validation
    // Must be exactly 12 digits AND pass Verhoeff checksum
    // Time complexity: O(n)  Space: O(1)
    // ──────────────────────────────────────────────────────────────
    public static boolean validateAadhaar(String aadhaar) {
        if (aadhaar == null) return false;
        // Remove spaces (Aadhaar is often written as 4-4-4)
        aadhaar = aadhaar.replaceAll("\\s+", "");
        if (!aadhaar.matches("\\d{12}")) return false;
        return verhoeffCheck(aadhaar);
    }

    /**
     * Verhoeff checksum validation.
     * Reverses the digit string and applies D, P, INV tables.
     * Returns true if the final sum == 0 (valid checksum).
     */
    private static boolean verhoeffCheck(String number) {
        int c = 0;
        int[] digits = new int[number.length()];
        // Convert char digits to int array (reversed)
        for (int i = 0; i < number.length(); i++) {
            digits[i] = number.charAt(number.length() - 1 - i) - '0';
        }
        for (int i = 0; i < digits.length; i++) {
            c = D[c][P[i % 8][digits[i]]];
        }
        return c == 0;
    }

    // ──────────────────────────────────────────────────────────────
    // Driving License Validation
    // Format: SS-YYYYNNNNNNN  (state code - year - 7 digits)
    // Example: DL-20190012345
    // ──────────────────────────────────────────────────────────────
    public static boolean validateDL(String dl) {
        if (dl == null || dl.isEmpty()) return false;
        dl = dl.trim().toUpperCase();
        // General Indian DL format: 2 letters, hyphen, 4-digit year, 7 digits
        return dl.matches("[A-Z]{2}-\\d{4}\\d{7}");
    }

    // ──────────────────────────────────────────────────────────────
    // Print validation result with reason
    // ──────────────────────────────────────────────────────────────
    public static void printValidationReport(String pan, String aadhaar, String dl) {
        System.out.println("\n===== DOCUMENT VALIDATION REPORT =====");
        System.out.printf("PAN     [%s] : %s%n", pan,
                validatePAN(pan) ? "VALID" : "INVALID — expected format: ABCDE1234F");
        System.out.printf("Aadhaar [%s] : %s%n", aadhaar,
                validateAadhaar(aadhaar) ? "VALID" : "INVALID — 12 digits + Verhoeff checksum failed");
        System.out.printf("DL      [%s] : %s%n", dl,
                validateDL(dl) ? "VALID" : "INVALID — expected format: XX-YYYYNNNNNNN");
        System.out.println("=======================================");
    }
}
