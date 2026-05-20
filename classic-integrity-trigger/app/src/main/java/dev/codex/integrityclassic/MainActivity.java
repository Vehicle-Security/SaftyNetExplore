package dev.codex.integrityclassic;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.os.Bundle;
import android.text.InputType;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Space;
import android.widget.TextView;
import android.widget.Toast;

import com.google.android.play.core.integrity.IntegrityManager;
import com.google.android.play.core.integrity.IntegrityManagerFactory;
import com.google.android.play.core.integrity.IntegrityServiceException;
import com.google.android.play.core.integrity.IntegrityTokenRequest;
import com.google.android.play.core.integrity.IntegrityTokenResponse;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;
import java.util.UUID;

public final class MainActivity extends Activity {
    private static final String PREFS = "classic_integrity_trigger";
    private static final String KEY_CLOUD_PROJECT = "cloud_project_number";
    private static final String KEY_DECODE_URL = "decode_url";

    private final SecureRandom secureRandom = new SecureRandom();

    private IntegrityManager integrityManager;
    private SharedPreferences prefs;
    private EditText cloudProjectInput;
    private EditText decodeUrlInput;
    private Button requestButton;
    private Button copyButton;
    private TextView statusText;
    private TextView verdictText;
    private TextView tokenText;
    private TextView logText;

    private boolean requestInFlight;
    private long sequence;
    private String lastToken;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        integrityManager = IntegrityManagerFactory.create(getApplicationContext());
        setContentView(buildContentView());
        appendLog("Ready. Tap the button to request one classic integrity token.");
    }

    private View buildContentView() {
        ScrollView scrollView = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(20), dp(20), dp(20));
        scrollView.addView(root);

        TextView title = new TextView(this);
        title.setText("Classic Integrity Trigger");
        title.setTextSize(24);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Tap once to request a fresh classic Play Integrity token, then decode it server-side.");
        subtitle.setTextSize(14);
        subtitle.setPadding(0, dp(6), 0, dp(16));
        root.addView(subtitle);

        root.addView(label("Cloud project number (optional for Play-distributed apps)"));
        cloudProjectInput = new EditText(this);
        cloudProjectInput.setSingleLine(true);
        cloudProjectInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        cloudProjectInput.setHint("123456789012");
        cloudProjectInput.setText(prefs.getString(KEY_CLOUD_PROJECT, ""));
        root.addView(cloudProjectInput, matchWrap());

        root.addView(space(12));
        root.addView(label("Decode backend URL (optional, required to show verdict levels)"));
        decodeUrlInput = new EditText(this);
        decodeUrlInput.setSingleLine(true);
        decodeUrlInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        decodeUrlInput.setHint("http://192.168.1.10:8080/decode");
        decodeUrlInput.setText(prefs.getString(KEY_DECODE_URL, ""));
        root.addView(decodeUrlInput, matchWrap());

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        buttons.setGravity(Gravity.CENTER_VERTICAL);
        buttons.setPadding(0, dp(16), 0, 0);

        requestButton = new Button(this);
        requestButton.setText("申请检测");
        requestButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                requestClassicToken();
            }
        });
        buttons.addView(requestButton, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));

        copyButton = new Button(this);
        copyButton.setText("复制 token");
        copyButton.setEnabled(false);
        copyButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyLastToken();
            }
        });
        LinearLayout.LayoutParams copyParams = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1);
        copyParams.setMarginStart(dp(12));
        buttons.addView(copyButton, copyParams);
        root.addView(buttons, matchWrap());

        statusText = valueText("Idle");
        statusText.setPadding(0, dp(18), 0, dp(10));
        root.addView(statusText, matchWrap());

        root.addView(label("Integrity verdict"));
        verdictText = monoText(formatVerdict(false, false, false, "未检测"));
        verdictText.setTextSize(15);
        root.addView(verdictText, matchWrap());

        root.addView(space(16));
        root.addView(label("Latest token summary"));
        tokenText = monoText("No token yet.");
        root.addView(tokenText, matchWrap());

        root.addView(space(16));
        root.addView(label("Log"));
        logText = monoText("");
        root.addView(logText, matchWrap());

        return scrollView;
    }

    private void requestClassicToken() {
        if (requestInFlight) {
            appendLog("Skipped request because one is already in flight.");
            return;
        }

        saveInputs();
        requestInFlight = true;
        requestButton.setEnabled(false);
        verdictText.setText(formatVerdict(false, false, false, "检测中"));

        long startedAt = System.currentTimeMillis();
        String nonce = createNonce(startedAt);

        IntegrityTokenRequest.Builder builder = IntegrityTokenRequest.builder().setNonce(nonce);
        Long cloudProjectNumber = readCloudProjectNumber();
        if (cloudProjectNumber != null) {
            builder.setCloudProjectNumber(cloudProjectNumber);
        }

        statusText.setText("Requesting classic integrity token...");
        appendLog("Start #" + sequence + ", nonce=" + nonce);

        integrityManager.requestIntegrityToken(builder.build())
                .addOnSuccessListener(this, response -> handleSuccess(response, nonce, startedAt))
                .addOnFailureListener(this, error -> handleFailure(error, nonce, startedAt));
    }

    private void handleSuccess(IntegrityTokenResponse response, String nonce, long startedAt) {
        long latencyMs = System.currentTimeMillis() - startedAt;
        lastToken = response.token();
        copyButton.setEnabled(true);

        String path = saveToken(nonce, lastToken, startedAt, latencyMs);
        tokenText.setText("length=" + lastToken.length()
                + "\npreview=" + preview(lastToken)
                + "\nnonce=" + nonce
                + "\nfile=" + path);
        appendLog("Token success #" + sequence + " in " + latencyMs + " ms, length=" + lastToken.length());

        String decodeUrl = decodeUrlInput.getText().toString().trim();
        if (decodeUrl.isEmpty()) {
            statusText.setText("Token received. Configure a decode backend to show integrity levels.");
            verdictText.setText(formatVerdict(false, false, false, "需要服务端解码"));
            requestInFlight = false;
            requestButton.setEnabled(true);
            return;
        }

        statusText.setText("Token received. Decoding verdict...");
        decodeVerdict(decodeUrl, nonce, lastToken);
    }

    private void handleFailure(Exception error, String nonce, long startedAt) {
        long latencyMs = System.currentTimeMillis() - startedAt;
        requestInFlight = false;
        requestButton.setEnabled(true);

        String message = error.getClass().getSimpleName() + ": " + error.getMessage();
        if (error instanceof IntegrityServiceException) {
            int code = ((IntegrityServiceException) error).getErrorCode();
            message = message + " (errorCode=" + code + ")";
        }
        statusText.setText("Failed in " + latencyMs + " ms");
        verdictText.setText(formatVerdict(false, false, false, "申请失败"));
        tokenText.setText("nonce=" + nonce + "\n" + message);
        appendLog("Failure #" + sequence + " in " + latencyMs + " ms: " + message);
    }

    private void decodeVerdict(String decodeUrl, String nonce, String token) {
        new Thread(() -> {
            try {
                JSONObject request = new JSONObject();
                request.put("packageName", getPackageName());
                request.put("nonce", nonce);
                request.put("integrityToken", token);

                String body = postJson(decodeUrl, request.toString());
                Verdict verdict = parseVerdict(body);
                runOnUiThread(() -> {
                    verdictText.setText(formatVerdict(verdict.basic, verdict.device, verdict.strong, verdict.note));
                    statusText.setText("Verdict decoded");
                    appendLog("Decoded verdict: basic=" + verdict.basic
                            + ", device=" + verdict.device
                            + ", strong=" + verdict.strong);
                    requestInFlight = false;
                    requestButton.setEnabled(true);
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    verdictText.setText(formatVerdict(false, false, false, "解码失败"));
                    statusText.setText("Decode failed: " + e.getMessage());
                    appendLog("Decode failed: " + e.getClass().getSimpleName() + ": " + e.getMessage());
                    requestInFlight = false;
                    requestButton.setEnabled(true);
                });
            }
        }, "integrity-decode").start();
    }

    private String postJson(String endpoint, String json) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) new URL(endpoint).openConnection();
        connection.setConnectTimeout(15000);
        connection.setReadTimeout(30000);
        connection.setRequestMethod("POST");
        connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        connection.setRequestProperty("Accept", "application/json");
        connection.setDoOutput(true);

        try (OutputStream out = connection.getOutputStream()) {
            out.write(json.getBytes(StandardCharsets.UTF_8));
        }

        int status = connection.getResponseCode();
        InputStream stream = status >= 200 && status < 300
                ? connection.getInputStream()
                : connection.getErrorStream();
        String body = readFully(stream);
        if (status < 200 || status >= 300) {
            throw new IOException("HTTP " + status + ": " + body);
        }
        return body;
    }

    private String readFully(InputStream stream) throws IOException {
        if (stream == null) {
            return "";
        }
        StringBuilder builder = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                builder.append(line);
            }
        }
        return builder.toString();
    }

    private Verdict parseVerdict(String json) throws JSONException {
        JSONObject root = new JSONObject(json);
        JSONObject payload = root.optJSONObject("tokenPayloadExternal");
        if (payload == null) {
            payload = root.optJSONObject("payload");
        }
        if (payload == null) {
            payload = root;
        }

        JSONObject deviceIntegrity = payload.optJSONObject("deviceIntegrity");
        JSONArray labels = deviceIntegrity == null
                ? new JSONArray()
                : deviceIntegrity.optJSONArray("deviceRecognitionVerdict");

        boolean basic = contains(labels, "MEETS_BASIC_INTEGRITY");
        boolean device = contains(labels, "MEETS_DEVICE_INTEGRITY");
        boolean strong = contains(labels, "MEETS_STRONG_INTEGRITY");
        String note = labels == null || labels.length() == 0 ? "无 deviceRecognitionVerdict" : "已刷新";
        return new Verdict(basic, device, strong, note);
    }

    private boolean contains(JSONArray array, String value) throws JSONException {
        if (array == null) {
            return false;
        }
        for (int i = 0; i < array.length(); i++) {
            if (value.equals(array.getString(i))) {
                return true;
            }
        }
        return false;
    }

    private String formatVerdict(boolean basic, boolean device, boolean strong, String note) {
        return "BASIC  : " + passFail(basic)
                + "\nDEVICE : " + passFail(device)
                + "\nSTRONG : " + passFail(strong)
                + "\n状态   : " + note;
    }

    private String passFail(boolean value) {
        return value ? "PASS" : "FAIL";
    }

    private void saveInputs() {
        prefs.edit()
                .putString(KEY_CLOUD_PROJECT, cloudProjectInput.getText().toString().trim())
                .putString(KEY_DECODE_URL, decodeUrlInput.getText().toString().trim())
                .apply();
    }

    private Long readCloudProjectNumber() {
        String raw = cloudProjectInput.getText().toString().trim();
        if (raw.isEmpty()) {
            return null;
        }
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            appendLog("Ignoring invalid cloud project number: " + raw);
            return null;
        }
    }

    private String createNonce(long startedAt) {
        sequence++;
        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);
        String message = getPackageName() + "|" + startedAt + "|" + sequence + "|"
                + UUID.randomUUID() + "|" + Base64.encodeToString(randomBytes, Base64.NO_WRAP);
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(message.getBytes(StandardCharsets.UTF_8));
            return Base64.encodeToString(hash, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        } catch (NoSuchAlgorithmException e) {
            return Base64.encodeToString(randomBytes, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        }
    }

    private String saveToken(String nonce, String token, long startedAt, long latencyMs) {
        File dir = new File(getFilesDir(), "classic-integrity");
        if (!dir.exists() && !dir.mkdirs()) {
            return "(save failed: cannot create " + dir.getAbsolutePath() + ")";
        }
        File out = new File(dir, fileTimestamp(startedAt) + "-seq" + sequence + ".txt");
        String content = "startedUtc=" + utcTimestamp(startedAt)
                + "\nlatencyMs=" + latencyMs
                + "\nnonce=" + nonce
                + "\ntokenLength=" + token.length()
                + "\ntoken=\n" + token + "\n";
        try (FileOutputStream stream = new FileOutputStream(out)) {
            stream.write(content.getBytes(StandardCharsets.UTF_8));
            return out.getAbsolutePath();
        } catch (IOException e) {
            return "(save failed: " + e.getMessage() + ")";
        }
    }

    private void copyLastToken() {
        if (lastToken == null || lastToken.isEmpty()) {
            return;
        }
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(ClipData.newPlainText("play-integrity-token", lastToken));
        Toast.makeText(this, "Token copied", Toast.LENGTH_SHORT).show();
    }

    private void appendLog(String message) {
        String line = utcTimestamp(System.currentTimeMillis()) + "  " + message;
        if (logText == null) {
            return;
        }
        CharSequence old = logText.getText();
        logText.setText(old.length() == 0 ? line : line + "\n" + old);
    }

    private TextView label(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(13);
        view.setTypeface(Typeface.DEFAULT_BOLD);
        return view;
    }

    private TextView valueText(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(16);
        return view;
    }

    private TextView monoText(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(12);
        view.setTypeface(Typeface.MONOSPACE);
        view.setTextIsSelectable(true);
        return view;
    }

    private Space space(int dp) {
        Space space = new Space(this);
        space.setLayoutParams(new LinearLayout.LayoutParams(1, dp(dp)));
        return space;
    }

    private LinearLayout.LayoutParams matchWrap() {
        return new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
        );
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private String preview(String token) {
        if (token.length() <= 48) {
            return token;
        }
        return token.substring(0, 24) + "..." + token.substring(token.length() - 24);
    }

    private String fileTimestamp(long millis) {
        SimpleDateFormat format = new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US);
        return format.format(new Date(millis));
    }

    private String utcTimestamp(long millis) {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(millis));
    }

    private static final class Verdict {
        final boolean basic;
        final boolean device;
        final boolean strong;
        final String note;

        Verdict(boolean basic, boolean device, boolean strong, String note) {
            this.basic = basic;
            this.device = device;
            this.strong = strong;
            this.note = note;
        }
    }
}
