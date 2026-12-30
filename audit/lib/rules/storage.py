"""Storage, database, and SQL injection code rules."""
from __future__ import annotations

# Each rule: id, title, severity, masvs, cwe, regex, glob, confidence, notes
STORAGE_RULES = [
    # ---------------- Storage ----------------
    dict(
        id="STORE-PLAINTEXT",
        title="Sensitive value written to SharedPreferences, DataStore, or private file without encryption",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="likely",
        regex=(
            r'\.putString(?:Set)?\(\s*"((?!(?:[^"]*[._])?(?:is_|has_|last_|next_|ts_|timestamp_|count_|total_|num_|first_|prev_)[^"]*?(?:token|password|passwd|pwd|secret|pin|otp|cvv|card|account|ssn|credential|passphrase|api_?key))[^"]*(?:token|password|passwd|pwd|secret|pin|otp|cvv|card|account|ssn|credential|passphrase|api_?key)(?![^"]*_(?:count|total|num|enabled|flag|present|set|verified|saved|last4))(?![^"]*_(?:url|uri|link|label|title|hint|placeholder|icon|image|policy|regex|length)")[^"]*)"'
            r'|(?:string|stringSet|int|long|boolean|float|double)PreferencesKey\s*\(\s*"((?!(?:[^"]*[._])?(?:is_|has_|last_|next_|ts_|timestamp_|count_|total_|num_|first_|prev_)[^"]*?(?:token|password|passwd|pwd|secret|pin|otp|cvv|card|account|ssn|credential|passphrase|api_?key))[^"]*(?:token|password|passwd|pwd|secret|pin|otp|cvv|card|account|ssn|credential|passphrase|api_?key)(?![^"]*_(?:count|total|num|enabled|flag|present|set|verified|saved|last4))(?![^"]*_(?:url|uri|link|label|title|hint|placeholder|icon|image|policy|regex|length)")[^"]*)"\s*\)'
            r'|DataStoreFactory(?:\s*\.\s*INSTANCE)?\s*\.\s*create\s*\('
            r'|\bby\s+(?:preferencesDataStore|dataStore)\s*\('
            r'|\bdataStore\s*\([^;\n]{0,200}(?:serializer|fileName)'
            r'|openFileOutput\s*\(\s*"([^"]*(?:token|password|passwd|pwd|secret|pin|otp|cvv|cred|ssn|passphrase|api_?key)(?![^"]*_(?:count|total|num|enabled|flag|present|set|verified|saved|last4))(?![^"]*_(?:url|uri|link|label|title|hint|placeholder|icon|image|policy|regex|length)(?:["\\/]|\.[A-Za-z0-9]+"))[^"]*)"'
            r'|new\s+FileOutputStream\s*\([^;\n]*(?:token|password|passwd|pwd|secret|pin|otp|cvv|cred|ssn|passphrase|api_?key)(?![^;]*_(?:count|total|num|enabled|flag|present|set|verified|saved|last4))(?![^;]*_(?:url|uri|link|label|title|hint|placeholder|icon|image|policy|regex|length)(?:\.[A-Za-z0-9]+)?"(?!\s*\+))[^;\n]*\)'
        ),
        note="Plaintext credentials/PII in app-private SharedPreferences, unencrypted Jetpack DataStore, or files; readable when backup or root is available.",
    ),
    dict(
        id="STORE-EXTERNAL",
        title="Data written to world-readable external storage",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="likely",
        # Only the world-readable legacy paths stay a defect: the shared
        # storage root and raw /sdcard/-rooted path literals.  App-scoped
        # APIs are the recommended pattern and are covered by
        # STORE-EXTERNAL-APPSCOPED below.
        regex=r'getExternalStorageDirectory|/sdcard/|/storage/emulated/',
        note="Legacy shared-storage paths are world-readable by peer apps on most devices.",
    ),
    dict(
        id="STORE-EXTERNAL-APPSCOPED",
        title="App-scoped external storage API used",
        severity="info",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        # Deliberately not a POSITIVE control: unlike the encrypted-storage
        # strengths, calling the recommended API is a usage signal (reported
        # as an informational lead), not a defensive control against an
        # attack class.
        regex=r'getExternalFilesDir|getExternalStoragePublicDirectory',
        note="Informational: getExternalFilesDir/getExternalStoragePublicDirectory are the recommended app-scoped (or per-type) external APIs and need no storage permission; report context, not a defect.",
    ),
    dict(
        id="STORE-MODE",
        title="World-readable/writable SharedPreferences mode",
        severity="high",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-732",
        glob="*.java",
        confidence="likely",
        regex=r'MODE_WORLD_(READABLE|WRITEABLE)',
        note="Deprecated world-accessible storage mode.",
    ),
    # ---------------- Additional Storage & Database ----------------
    dict(
        id="STORE-SQLI",
        title="SQL query constructed via string concatenation (SQLi risk)",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-89",
        glob="*.java",
        confidence="likely",
        regex=(
            r'(?:rawQuery|execSQL)\s*\(\s*"(?i:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\s+[^"\n]*"\s*\+'
            r'|=\s*"\s*(?i:SELECT\b[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|CREATE\s+TABLE|DROP\s+TABLE|ALTER\s+TABLE)\b[^"\n]*"\s*\+'
            r'|(?:rawQuery|execSQL)\s*\(\s*"(?i:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\s+[^"\n]*(?<!\\)\$\{?[A-Za-z_][^"\n]*"'
            r'|=\s*"\s*(?i:SELECT\b[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|CREATE\s+TABLE|DROP\s+TABLE|ALTER\s+TABLE)\b[^"\n]*(?<!\\)\$\{?[A-Za-z_][^"\n]*"'
        ),
        note="Dynamic SQL queries built with string concatenation are susceptible to SQL injection.",
    ),
    dict(
        id="STORE-TEMP-FILE",
        title="Insecure temporary file creation in shared directory",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-377",
        glob="*.java",
        confidence="potential",
        regex=r'File\s*\.\s*createTempFile\s*\(\s*"[^"]*",\s*"[^"]*"\s*\)',
        note="createTempFile without a directory argument places files in the default shared temp directory.",
    ),
    dict(
        id="STORE-ENCRYPTED-DATASTORE",
        title="Encrypted Jetpack DataStore (Tink AEAD / Keystore-backed)",
        severity="info",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="confirmed",
        # Anchors on Jetpack DataStore creation/delegate/Serializer; static.scan_code()
        # requires Tink (Aead/StreamingAead/AndroidKeysetManager) or AndroidKeyStore+Cipher.
        regex=(
            r'DataStoreFactory(?:\s*\.\s*INSTANCE)?\s*\.\s*create\s*\('
            r'|\bby\s+(?:preferencesDataStore|dataStore)\s*\('
            r'|\bdataStore\s*\([^;\n]{0,200}(?:serializer|fileName)'
            r'|(?:class|object)\s+[A-Za-z_][A-Za-z0-9_]*[^{;\n]{0,120}\bSerializer\s*<'
        ),
        note="Positive control: Jetpack DataStore paired with Tink AEAD or AndroidKeyStore encryption.",
    ),
    dict(
        id="STORE-ENCRYPTED-DB",
        title="Encrypted database in use (SQLCipher)",
        severity="info",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="confirmed",
        regex=r'net\.sqlcipher\b|SQLiteDatabase\.openOrCreateDatabase\s*\([^,]+,[^,]+,[^)]*cipher|SQLiteDatabase\.loadLibs\s*\(',
        note="Positive control: SQLCipher encrypted database engine in use.",
    ),
    dict(
        id="STORE-PLAINTEXT-DB",
        title="Plaintext SQLite database used for credential or sensitive storage",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        regex=r'openOrCreateDatabase\s*\(\s*"[^"]{0,512}(?:user|cred|account|token|secret|auth|login|pass)[^"]{0,512}"\s*,|(?:SQLiteOpenHelper|SQLiteDatabase)[\s\S]{0,250}?(?:user|cred|account|token|secret|auth|login|pass)[\s\S]{0,100}?(?:getWritableDatabase|getReadableDatabase)\s*\(',
        note="Plaintext SQLite database creation or access for credentials/tokens without database-level encryption.",
    ),
    dict(
        id="STORE-UNENCRYPTED-REALM",
        title="Realm database configured without encryptionKey",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        # static.scan_code() checks the builder chain for .encryptionKey(.
        regex=r'RealmConfiguration\s*\.\s*Builder\s*\(',
        note="Realm databases are stored unencrypted on disk unless .encryptionKey(...) is configured on RealmConfiguration.Builder.",
    ),
    dict(
        id="STORE-UNENCRYPTED-ROOM",
        title="Room database created without SQLCipher openHelperFactory",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        # static.scan_code() checks the builder chain for .openHelperFactory(.
        regex=r'Room\s*\.\s*databaseBuilder\s*\(',
        note="Room persists SQLite tables in plaintext unless configured with an encrypted SupportSQLiteOpenHelper.Factory via .openHelperFactory(...).",
    ),
    dict(
        id="STORE-UNENCRYPTED-MMKV",
        title="MMKV store initialized without encryption cryptKey",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        # static.scan_code() inspects arguments to verify whether a non-null cryptKey is supplied.
        regex=r'MMKV\s*\.\s*(?:defaultMMKV|mmkvWithID)\s*\(',
        note="MMKV stores key-value pairs in plaintext mmap files unless initialized with a non-null cryptKey parameter.",
    ),
]
