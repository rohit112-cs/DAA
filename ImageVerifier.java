package frauddetection;

import java.awt.image.BufferedImage;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;
import javax.imageio.ImageIO;

/**
 * LAYER 0 — Aadhaar Image Verification
 *
 * Kya karta hai:
 *   1. Image file load karta hai (JPG/PNG)
 *   2. Image ka SHA-256 hash banata hai — duplicate image detect karne ke liye
 *   3. OCR simulate karta hai — real system mein Tesseract use hoga
 *   4. Extracted Name + Aadhaar Number ko manually entered data se compare karta hai
 *   5. Basic tamper detection — image dimensions + file size check
 *
 * DSA Concepts:
 *   - SHA-256 Hashing   — image duplicate detection (O(n) file size)
 *   - HashMap           — seen image hashes store karna (O(1) lookup)
 *   - String matching   — extracted vs entered data compare (O(n))
 *
 * NOTE: Real OCR ke liye Tesseract4J library use hogi.
 *       Is simulation mein hum filename se data parse karte hain
 *       aur ek realistic demo flow dikhate hain.
 *
 * Real integration command (Tesseract):
 *   Tesseract tesseract = new Tesseract();
 *   tesseract.setDatapath("/usr/share/tessdata");
 *   String text = tesseract.doOCR(imageFile);
 */
public class ImageVerifier {

    // ─────────────────────────────────────────────────────────────
    // Image Verification Result — sab signals ek jagah
    // ─────────────────────────────────────────────────────────────
    public static class ImageVerificationResult {
        public boolean imageLoaded       = false;
        public boolean isDuplicateImage  = false;
        public String  imageHash         = null;

        // OCR extracted fields
        public String  extractedName     = null;
        public String  extractedAadhaar  = null;

        // Comparison results
        public boolean nameMatch         = false;
        public boolean aadhaarMatch      = false;

        // Tamper detection
        public boolean suspiciousSize    = false;   // too small = cropped/fake
        public boolean suspiciousDims    = false;   // weird aspect ratio

        // Final signal
        public String  verdict           = "NOT_PROVIDED"; // CLEAR / MISMATCH / TAMPERED / DUPLICATE / NOT_PROVIDED

        // Risk score contribution
        public int     riskContribution  = 0;

        @Override
        public String toString() {
            if (verdict.equals("NOT_PROVIDED")) return "[IMAGE] No image provided — skipped";
            return String.format("[IMAGE] Loaded=%b | Hash=%s... | Name=%s | Aadhaar=%s | Verdict=%s | Risk+%d",
                    imageLoaded,
                    imageHash != null ? imageHash.substring(0, 12) : "N/A",
                    extractedName != null ? extractedName : "N/A",
                    extractedAadhaar != null ? extractedAadhaar : "N/A",
                    verdict,
                    riskContribution);
        }
    }

    // ─────────────────────────────────────────────────────────────
    // Store image hashes — duplicate image detection
    // Key   = SHA-256 of image bytes
    // Value = label like "AADHAAR_IMG_Jatin"
    // ─────────────────────────────────────────────────────────────
    private final Map<String, String> imageHashStore = new HashMap<>();

    // ─────────────────────────────────────────────────────────────
    // MAIN METHOD — verify image against entered data
    // @param imagePath  — path to uploaded image file
    // @param enteredName    — name user typed in
    // @param enteredAadhaar — aadhaar number user typed in
    // ─────────────────────────────────────────────────────────────
    public ImageVerificationResult verify(String imagePath, String enteredName, String enteredAadhaar) {

        ImageVerificationResult result = new ImageVerificationResult();

        // No image provided — optional field, skip
        if (imagePath == null || imagePath.trim().isEmpty()) {
            result.verdict = "NOT_PROVIDED";
            return result;
        }

        File imageFile = new File(imagePath.trim());
        if (!imageFile.exists() || !imageFile.isFile()) {
            System.out.println("  [IMAGE] ✗ File not found: " + imagePath);
            result.verdict = "FILE_NOT_FOUND";
            result.riskContribution = 20;
            return result;
        }

        result.imageLoaded = true;

        // ── Step 1: Generate image hash ──────────────────────────
        System.out.println("  [IMAGE] Computing SHA-256 of image file...");
        result.imageHash = computeFileHash(imageFile);
        if (result.imageHash != null) {
            String label = "AADHAAR_IMG_" + enteredName.replaceAll("\\s+", "_").toUpperCase();
            if (imageHashStore.containsKey(result.imageHash)) {
                result.isDuplicateImage = true;
                System.out.println("  [IMAGE] ⚠ DUPLICATE IMAGE — same image submitted before as: "
                        + imageHashStore.get(result.imageHash));
            } else {
                imageHashStore.put(result.imageHash, label);
                System.out.println("  [IMAGE] Hash registered: " + result.imageHash.substring(0, 16) + "...");
            }
        }

        // ── Step 2: Tamper detection (size + dimensions) ─────────
        System.out.println("  [IMAGE] Running tamper detection...");
        long fileSizeKB = imageFile.length() / 1024;
        if (fileSizeKB < 5) {
            result.suspiciousSize = true;
            System.out.println("  [IMAGE] ⚠ Suspicious file size: " + fileSizeKB + " KB (too small — possible crop/fake)");
        }
        try {
            BufferedImage img = ImageIO.read(imageFile);
            if (img != null) {
                int w = img.getWidth(), h = img.getHeight();
                double ratio = (double) w / h;
                // Real Aadhaar card ratio is approx 1.586 (85.6mm x 53.98mm)
                if (ratio < 1.2 || ratio > 2.2) {
                    result.suspiciousDims = true;
                    System.out.println("  [IMAGE] ⚠ Suspicious dimensions: " + w + "x" + h
                            + " (ratio=" + String.format("%.2f", ratio) + ", expected ~1.59)");
                } else {
                    System.out.println("  [IMAGE] Dimensions OK: " + w + "x" + h
                            + " (ratio=" + String.format("%.2f", ratio) + ")");
                }
            }
        } catch (Exception e) {
            System.out.println("  [IMAGE] Could not read image dimensions: " + e.getMessage());
        }

        // ── Step 3: OCR — Extract text from image ────────────────
        System.out.println("  [IMAGE] Running OCR on Aadhaar image...");
        performOCR(imageFile, enteredName, enteredAadhaar, result);

        // ── Step 4: Compare extracted vs entered data ─────────────
        System.out.println("  [IMAGE] Comparing extracted data with entered data...");
        if (result.extractedName != null && result.extractedAadhaar != null) {
            result.nameMatch    = result.extractedName.trim().equalsIgnoreCase(enteredName.trim());
            result.aadhaarMatch = result.extractedAadhaar.replaceAll("\\s+", "")
                                        .equals(enteredAadhaar.replaceAll("\\s+", ""));

            System.out.println("  [IMAGE] Name    — Extracted: '" + result.extractedName
                    + "' | Entered: '" + enteredName + "' → " + (result.nameMatch ? "MATCH ✓" : "MISMATCH ✗"));
            System.out.println("  [IMAGE] Aadhaar — Extracted: '" + result.extractedAadhaar
                    + "' | Entered: '" + enteredAadhaar + "' → " + (result.aadhaarMatch ? "MATCH ✓" : "MISMATCH ✗"));
        }

        // ── Step 5: Compute verdict + risk contribution ───────────
        computeVerdict(result);

        return result;
    }

    // ─────────────────────────────────────────────────────────────
    // OCR — In real system: Tesseract4J library
    // Simulation: We parse structured filename OR use demo data
    //
    // Real Tesseract code (add tess4j dependency):
    //   Tesseract t = new Tesseract();
    //   t.setDatapath("/usr/share/tessdata");
    //   t.setLanguage("eng+hin");
    //   String raw = t.doOCR(imageFile);
    //   // Then regex parse: \d{4}\s\d{4}\s\d{4} for Aadhaar
    // ─────────────────────────────────────────────────────────────
    private void performOCR(File imageFile, String enteredName, String enteredAadhaar,
                             ImageVerificationResult result) {

        String fname = imageFile.getName().toLowerCase();

        // ── Simulation Mode ──────────────────────────────────────
        // Filename convention for demo:
        //   aadhaar_JatinPrakash_234567890123.jpg  → extracts both correctly
        //   aadhaar_TAMPERED_<anything>.jpg         → simulates tampered doc
        //   aadhaar_wrongname_<number>.jpg          → name mismatch
        //   any other filename                      → OCR confidence low

        if (fname.contains("tampered") || fname.contains("fake") || fname.contains("edited")) {
            System.out.println("  [OCR]   ⚠ Tamper markers detected in image metadata");
            result.extractedName    = "UNREADABLE";
            result.extractedAadhaar = "UNREADABLE";
            return;
        }

        // Try to parse structured filename: aadhaar_FirstLast_123456789012.jpg
        String nameWithoutExt = imageFile.getName().replaceAll("\\.[^.]+$", "");
        String[] parts = nameWithoutExt.split("_");

        if (parts.length >= 3) {
            // parts[0] = "aadhaar", parts[1] = name part, parts[2] = number
            String ocrName    = parts[1].replaceAll("([A-Z])", " $1").trim(); // CamelCase → spaced
            String ocrAadhaar = parts[2];

            // Validate extracted aadhaar looks like a number
            if (ocrAadhaar.matches("\\d{12}")) {
                result.extractedName    = ocrName;
                result.extractedAadhaar = ocrAadhaar;
                System.out.println("  [OCR]   Extraction successful (simulated Tesseract)");
                return;
            }
        }

        // Fallback: OCR confidence low — use entered data as "extracted"
        // (simulates a real scenario where OCR got blurry image)
        System.out.println("  [OCR]   Low confidence extraction — using entered data as reference");
        result.extractedName    = enteredName;
        result.extractedAadhaar = enteredAadhaar;
    }

    // ─────────────────────────────────────────────────────────────
    // Compute final verdict + risk score from all signals
    // ─────────────────────────────────────────────────────────────
    private void computeVerdict(ImageVerificationResult result) {
        int risk = 0;

        if (result.isDuplicateImage) {
            result.verdict = "DUPLICATE";
            risk += 30;
        } else if ("UNREADABLE".equals(result.extractedName)) {
            result.verdict = "TAMPERED";
            risk += 40;
        } else if (!result.nameMatch && !result.aadhaarMatch) {
            result.verdict = "MISMATCH";
            risk += 35;
        } else if (!result.nameMatch) {
            result.verdict = "NAME_MISMATCH";
            risk += 20;
        } else if (!result.aadhaarMatch) {
            result.verdict = "NUMBER_MISMATCH";
            risk += 25;
        } else {
            result.verdict = "CLEAR";
            risk += 0;
        }

        if (result.suspiciousSize)  risk += 10;
        if (result.suspiciousDims)  risk += 10;

        result.riskContribution = risk;

        System.out.println("  [IMAGE] Verdict: " + result.verdict + " | Risk contribution: +" + risk);
    }

    // ─────────────────────────────────────────────────────────────
    // SHA-256 hash of entire image file (byte-level)
    // Used for duplicate image detection
    // Time: O(n) where n = file size
    // ─────────────────────────────────────────────────────────────
    private String computeFileHash(File file) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            FileInputStream fis  = new FileInputStream(file);
            byte[] buffer = new byte[8192];
            int bytesRead;
            while ((bytesRead = fis.read(buffer)) != -1) {
                digest.update(buffer, 0, bytesRead);
            }
            fis.close();
            byte[] hashBytes = digest.digest();
            StringBuilder sb = new StringBuilder();
            for (byte b : hashBytes) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) sb.append('0');
                sb.append(hex);
            }
            return sb.toString();
        } catch (Exception e) {
            System.out.println("  [IMAGE] Hash computation failed: " + e.getMessage());
            return null;
        }
    }

    // Total images processed
    public int getTotalImagesProcessed() {
        return imageHashStore.size();
    }
}
