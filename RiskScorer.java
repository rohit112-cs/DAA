package frauddetection;

import java.util.ArrayList;
import java.util.List;

/**
 * LAYER 5 — Risk Scoring Engine
 *
 * DSA / Algorithm concepts:
 *   - Greedy weighted scoring (each risk factor adds to total score)
 *   - Threshold classification (score → LOW / MEDIUM / HIGH)
 *
 * Risk factors and weights:
 *   - Document format invalid          : +30 points
 *   - Aadhaar checksum fail            : +25 points
 *   - Name mismatch with govt DB       : +20 points
 *   - Document not found in govt DB    : +20 points
 *   - Flagged in govt records          : +50 points
 *   - Duplicate identity (hash match)  : +40 points
 *   - Linked to large cluster (≥5)     : +20 points
 *   - Cycle detected in graph          : +25 points
 *   - High degree centrality node      : +15 points
 *   - Multiple flagged neighbors       : +10 per flagged neighbor
 *
 * Final classification:
 *   0–29   → LOW RISK
 *   30–59  → MEDIUM RISK
 *   60+    → HIGH RISK
 */
public class RiskScorer {

    // ──────────────────────────────────────────────────────────────
    // Risk report object — stores all signals and final score
    // ──────────────────────────────────────────────────────────────
    public static class RiskReport {
        public final String personId;
        public int totalScore;
        public final List<String> riskSignals = new ArrayList<>();
        public String riskLevel;

        public RiskReport(String personId) {
            this.personId = personId;
            this.totalScore = 0;
        }

        public void addSignal(String signal, int weight) {
            riskSignals.add(String.format("[+%2d] %s", weight, signal));
            totalScore += weight;
        }

        public void computeRiskLevel() {
            if      (totalScore >= 60) riskLevel = "HIGH RISK";
            else if (totalScore >= 30) riskLevel = "MEDIUM RISK";
            else                       riskLevel = "LOW RISK";
        }

        public void printReport() {
            System.out.println("\n╔══════════════════════════════════════════╗");
            System.out.printf( "║  FRAUD RISK REPORT — %-20s║%n", personId);
            System.out.println("╠══════════════════════════════════════════╣");
            if (riskSignals.isEmpty()) {
                System.out.println("║  No risk signals detected                ║");
            } else {
                for (String signal : riskSignals) {
                    System.out.printf("║  %-40s║%n", signal);
                }
            }
            System.out.println("╠══════════════════════════════════════════╣");
            System.out.printf( "║  TOTAL SCORE : %-3d                        ║%n", totalScore);
            System.out.printf( "║  RISK LEVEL  : %-10s                  ║%n", riskLevel);
            System.out.println("╚══════════════════════════════════════════╝");
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Build a full risk report for a person
    // Takes in all signals from previous layers
    // ──────────────────────────────────────────────────────────────
    public RiskReport computeRisk(
            String personId,
            boolean panFormatValid,
            boolean aadhaarFormatValid,
            boolean dlFormatValid,
            GovernmentAPISimulator.VerificationStatus aadhaarStatus,
            GovernmentAPISimulator.VerificationStatus panStatus,
            boolean isDuplicate,
            boolean isInLargeCluster,
            boolean cycleDetected,
            boolean isHighDegreeNode,
            int flaggedNeighborCount,
            ImageVerifier.ImageVerificationResult imageResult   // Layer 0
    ) {
        RiskReport report = new RiskReport(personId);

        // ── Document format checks ──
        if (!panFormatValid)     report.addSignal("PAN format invalid",     30);
        if (!aadhaarFormatValid) report.addSignal("Aadhaar format/checksum invalid", 25);
        if (!dlFormatValid)      report.addSignal("DL format invalid",      15);

        // ── Government API results ──
        if (aadhaarStatus == GovernmentAPISimulator.VerificationStatus.FLAGGED)
            report.addSignal("Aadhaar FLAGGED in govt records", 50);
        else if (aadhaarStatus == GovernmentAPISimulator.VerificationStatus.NAME_MISMATCH)
            report.addSignal("Aadhaar name mismatch", 20);
        else if (aadhaarStatus == GovernmentAPISimulator.VerificationStatus.NOT_FOUND)
            report.addSignal("Aadhaar not found in UIDAI DB", 20);

        if (panStatus == GovernmentAPISimulator.VerificationStatus.NAME_MISMATCH)
            report.addSignal("PAN name mismatch", 20);
        else if (panStatus == GovernmentAPISimulator.VerificationStatus.NOT_FOUND)
            report.addSignal("PAN not found in NSDL DB", 20);

        // ── Hash engine signals ──
        if (isDuplicate)
            report.addSignal("Duplicate identity detected (hash match)", 40);

        // ── Graph-based signals ──
        if (isInLargeCluster)
            report.addSignal("Part of large suspicious cluster (≥5 nodes)", 20);
        if (cycleDetected)
            report.addSignal("Cycle detected in identity graph", 25);
        if (isHighDegreeNode)
            report.addSignal("High centrality node — possible fraud hub", 15);

        int neighborRisk = flaggedNeighborCount * 10;
        if (flaggedNeighborCount > 0)
            report.addSignal("Linked to " + flaggedNeighborCount + " flagged neighbor(s)", neighborRisk);

        // ── Layer 0: Image Verification signals ──
        if (imageResult != null) {
            switch (imageResult.verdict) {
                case "TAMPERED":
                    report.addSignal("Aadhaar image appears TAMPERED/EDITED", 40);
                    break;
                case "DUPLICATE":
                    report.addSignal("Duplicate image — same image submitted before", 30);
                    break;
                case "MISMATCH":
                    report.addSignal("Image name AND number mismatch with entered data", 35);
                    break;
                case "NAME_MISMATCH":
                    report.addSignal("Image name mismatch with entered name", 20);
                    break;
                case "NUMBER_MISMATCH":
                    report.addSignal("Image Aadhaar number mismatch with entered number", 25);
                    break;
                case "FILE_NOT_FOUND":
                    report.addSignal("Provided image path invalid / file missing", 20);
                    break;
                case "CLEAR":
                    // No risk — image verified clean
                    break;
                // NOT_PROVIDED = optional field, no penalty
            }
            if (imageResult.suspiciousSize)
                report.addSignal("Aadhaar image suspiciously small (possible crop/fake)", 10);
            if (imageResult.suspiciousDims)
                report.addSignal("Aadhaar image aspect ratio invalid (not standard card)", 10);
        }

        report.computeRiskLevel();
        return report;
    }
}
