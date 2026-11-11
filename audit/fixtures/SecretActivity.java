package com.secaudit.fixture;

import android.app.Activity;

public class SecretActivity extends Activity {
    public String getSecret() { return VulnApp.API_KEY; }
}
