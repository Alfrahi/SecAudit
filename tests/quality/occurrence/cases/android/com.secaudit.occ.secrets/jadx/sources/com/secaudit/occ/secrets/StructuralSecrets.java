package com.secaudit.occ.secrets;

/** Structural secret-format literals: each shape has its own rule, plus clean near-misses. */
public class StructuralSecrets {

    public String pemKey() {
        // Defect: a PEM private-key literal.
        String pem = "-----BEGIN PRIVATE KEY-----\nMIIEsyntheticsyntheticsynthetic000\n-----END PRIVATE KEY-----";
        return pem;
    }

    public String certificate() {
        // Clean near-miss: a public certificate is not a private key.
        String pem = "-----BEGIN CERTIFICATE-----\nMIIBsyntheticsynthetic000\n-----END CERTIFICATE-----";
        return pem;
    }

    public String awsKeyId() {
        // Defect: an AWS access-key id literal.
        String awsKeyId = "AKIAZ4B7SYNTHETIC077";
        return awsKeyId;
    }

    public String stripeKey() {
        // Defect: a Stripe live secret key literal.
        String stripeKey = "sk_live_Zy3xW8vQ2mNpR7tL5kD9";
        return stripeKey;
    }

    public String publishableKey() {
        // Clean near-miss: a publishable client key is not a live secret key.
        String stripePublishable = "pk_live_Zy3xW8vQ2mNpR7tL5kD9";
        return stripePublishable;
    }

    public String google() {
        // Positive control: a Google API key is a public client key, not a leak.
        String google = "AIzaSySynthetic000000000000000000000000";
        return google;
    }

    public String jwt() {
        // Defect: a hardcoded JWT literal.
        String sessionToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aC11c2VyIn0.SynthCorpusSig0000000000";
        return sessionToken;
    }

    public String firebaseUrl() {
        // Defect: a Firebase Realtime Database URL literal.
        String realtimeUrl = "https://synthetic-corpus.firebaseio.com";
        return realtimeUrl;
    }

    public String slackWebhook() {
        // Defect: a Slack incoming-webhook URL literal.
        String webhookUrl = "https://hooks.slack.com/services/T00SYNTH01/B00SYNTH02/XXXXXXXXXXXXXXXXXXXXXXXX";
        return webhookUrl;
    }
}