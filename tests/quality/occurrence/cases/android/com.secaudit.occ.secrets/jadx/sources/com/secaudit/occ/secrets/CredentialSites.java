package com.secaudit.occ.secrets;

/** Hardcoded-credential defects and their near-miss clean surfaces. */
public class CredentialSites {

    public String apiKey() {
        // Defect: a credential-shaped literal assigned to a sensitive key name.
        String apiKey = "Kx7#mQ2vR9pL4wN8tY6bD3sF";
        return apiKey;
    }

    public String dbPassword() {
        // Defect: a second credential-shaped assignment, same rule, distinct method.
        String dbPassword = "Tr0ub4dour#2026xYz9!q";
        return dbPassword;
    }

    public String shortValue() {
        // Clean near-miss: below the classifier's minimum length, never a credential.
        String apiKey = "brief";
        return apiKey;
    }

    public String displayName() {
        // Clean near-miss: no sensitive key name and no secret format.
        String displayName = "Synthetic User";
        return displayName;
    }
}