// SPDX-FileCopyrightText: 2026 trollkillerin
// SPDX-License-Identifier: GPL-3.0-only
package org.adbagentmonitor;
import android.app.*;
import android.content.*;
import android.graphics.*;
import android.graphics.drawable.*;
import android.os.*;
import android.text.*;
import android.text.style.*;
import android.view.*;
import android.widget.*;
import java.util.*;

public class MainActivity extends Activity {
    @Override protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(LocaleHelper.wrap(base));
    }
    private TextView statusText;
    private LinearLayout clientsRow;
    private volatile boolean clientsRunning; private volatile int clientsGen;
    private volatile java.util.Set<String> hiddenClients = java.util.Collections.emptySet();
    private ImageView avatarImg;
    private TextView agentNameView;
    private View statusDot;
    private ListView list;
    private ImageView blurBg;
    private View capsuleView;
    private ImageView gearBlurBg;
    private View gearBubbleView;
    private ImageView nameBlurBg;
    private View nameBubbleView;
    private final java.util.List<Object[]> clientBubbles = new ArrayList<>();
    private EditText search;
    private Store.Listener storeListener;
    private Thread clientsThread, watcherThread;
    private final java.util.concurrent.atomic.AtomicInteger refillSeq = new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.ExecutorService refillExecutor =
        java.util.concurrent.Executors.newSingleThreadExecutor();
    private final java.util.concurrent.atomic.AtomicBoolean refillRunning =
        new java.util.concurrent.atomic.AtomicBoolean();
    private final java.util.concurrent.atomic.AtomicBoolean refillPending =
        new java.util.concurrent.atomic.AtomicBoolean();
    private int pendingRestorePos = -1;
    private int pendingRestoreOffset = 0;
    private String pendingRestoreSearch = null;
    // Survives activity recreation (rotation/theme) within this process,
    // but not process death. Together with savedInstanceState this lets
    // onCreate tell a same-process recreation from reopening the app:
    // saved != null with the flag set is a recreation; anything else
    // (fresh start, reopen after closing, restore after process death)
    // is a reopening.
    private static boolean mainActivityCreatedInProcess;
    private boolean initialBottomPending;
    private boolean activityResumed;
    // Palette this instance's views were built with. Settings recreates
    // itself on a theme/accent change and re-inits the static palette,
    // so comparing against ThemeHelper.dark/accent on return would
    // always match and this screen would keep its old colors.
    private boolean builtDark;
    private int builtAccent;
    private boolean builtBlurEnabled;
    private int userScrollGeneration;
    // Exact scroll anchor captured when opening Settings. Returning must
    // restore this position+offset, not wherever refill/recreate/
    // autoscroll on resume would otherwise lift the page to. The row
    // count/last-row id detect a genuinely new visible command while
    // away, which is the only Settings-return case that may go to the
    // bottom (and only with autoscroll on).
    private boolean settingsReturnPending;
    private int settingsReturnPos = -1;
    private int settingsReturnOffset;
    private String settingsReturnEventId;
    private int settingsReturnOccurrence;
    private int settingsReturnRowCount;
    private String settingsReturnLastRowEventId;
    private volatile boolean clientsPollKnown;
    private volatile long clientsPollMs;
    private volatile boolean clientsPollUnparsedAdbd;
    private volatile boolean adbdChildrenKnown;
    private volatile boolean hasAdbdChildren;
    private volatile long adbdChildrenMs;
    private boolean rootEnabled() {
        return getSharedPreferences("cfg", MODE_PRIVATE).getBoolean("root_enabled", false);
    }
    private volatile boolean rootVerified;
    private volatile boolean rootVerifying;
    /** Root features only start after a fresh "id -u" probe in
     *  this activity instance proves the grant is still there.
     *  Closing the app destroys the root shell, so reopening it
     *  re-checks from scratch: if root was revoked in the root
     *  manager meanwhile, the setting is persisted back to off,
     *  the shell gate closes, an error is shown and the switch in
     *  Settings reads off again, instead of staying on while
     *  every root feature fails. Returning from Settings after
     *  enabling root there goes through the same probe before
     *  the polls start. */
    private void startRootFeaturesIfGranted() {
        if (!rootEnabled()) { rootVerified = false; return; }
        if (rootVerified) {
            RootShell.get().reopen(); startClientsPoll(); startAdbdWatcher();
            return;
        }
        if (rootVerifying) return;
        rootVerifying = true;
        RootShell.get().reopen();
        new Thread(() -> {
            boolean granted = false;
            try {
                granted = "0".equals(
                    RootShell.get().exec("id -u", 30000).trim());
            } catch (Exception ignored) {}
            if (!granted) {
                getSharedPreferences("cfg", MODE_PRIVATE).edit()
                    .putBoolean("root_enabled", false).commit();
                RootShell.get().close();
            }
            final boolean ok = granted;
            runOnUiThread(() -> {
                // The activity may have been destroyed while the
                // probe waited on the root manager: onDestroy
                // already closed the shell, so a late callback
                // must not reopen it or start polls/watcher for a
                // dead instance. The preference was already
                // persisted back to off above when not granted.
                if (isDestroyed()) return;
                rootVerifying = false;
                rootVerified = ok;
                if (ok) {
                    if (rootEnabled()) {
                        RootShell.get().reopen();
                        startClientsPoll(); startAdbdWatcher();
                    }
                } else {
                    Toast.makeText(this, getString(R.string.root_not_granted),
                        Toast.LENGTH_LONG).show();
                    refreshStatus();
                }
            });
        }).start();
    }
    /** Visible focus ring for the glass bubbles (keyboard / switch access). */
    private void focusRing(View v, GradientDrawable fg) {
        v.setFocusable(true);
        v.setOnFocusChangeListener((view, focused) ->
            fg.setStroke(dp(focused ? 3 : 0), focused ? ThemeHelper.accent : Color.TRANSPARENT));
    }
    private final Handler refillHandler = new Handler(Looper.getMainLooper());
    private final Handler searchHandler = new Handler(Looper.getMainLooper());
    private Runnable statusTimer;
    private android.view.ViewTreeObserver.OnPreDrawListener blurListener;
    private long lastBlurMs;
    private volatile java.util.Set<String> lastClients;
    private volatile java.util.Map<String,String[]> clientEndpoints = new java.util.concurrent.ConcurrentHashMap<>();
    private Bitmap fullBlurBmp, capsuleBlurBmp, gearBlurBmp, nameBlurBmp, downBlurBmp;
    private ImageView downBlurBg; private View downBubbleView;
    private Bitmap reuseBmp(Bitmap b, int w, int h){
        if (b != null && b.getWidth() == w && b.getHeight() == h) return b;
        return Bitmap.createBitmap(Math.max(1,w), Math.max(1,h), Bitmap.Config.ARGB_8888);
    }
    private Bitmap cropFrom(Bitmap full, Bitmap reuse, int x, int y, int w, int h, int scale){
        Bitmap out = reuseBmp(reuse, Math.max(1, w/scale), Math.max(1, h/scale));
        Canvas c = new Canvas(out);
        c.drawColor(ThemeHelper.bg);
        c.drawBitmap(full, new Rect(Math.max(0,x/scale), Math.max(0,y/scale),
            Math.min(full.getWidth(), (x+w)/scale), Math.min(full.getHeight(), (y+h)/scale)),
            new Rect(0, 0, out.getWidth(), out.getHeight()), null);
        return out;
    }
    private BaseAdapter adapter;
    private final List<Row> rows = new ArrayList<>();
    private static class Row { Store.Event e; CharSequence text; Row(Store.Event e, CharSequence t){this.e=e;text=t;} }
    // Formatted-row cache, touched only on the refill executor.
    // Events are immutable and deduplicated by id once stored, so a
    // refill (every new event, search keystroke, resume) reuses the
    // rows and lowercase search text instead of re-reading every
    // large output file through fullOutput() and reformatting the
    // whole history. Bounded by total chars with eldest eviction,
    // pruned to the live snapshot on each refill (so cleared or
    // trimmed events drop out promptly), and invalidated when the
    // palette or locale the spans/search text were built with
    // changes.
    private static class CachedRows {
        final List<Row> rows; final String searchLower; final int chars;
        CachedRows(List<Row> r, String s, int c){rows=r;searchLower=s;chars=c;}
    }
    private static final int MAX_ROW_CACHE_CHARS = 8_000_000;
    private final java.util.LinkedHashMap<String,CachedRows> rowCache =
        new java.util.LinkedHashMap<>(256, 0.75f, true);
    private long rowCacheChars;
    private String rowCacheStyle;
    private int dp(float v){ return Math.round(v*getResources().getDisplayMetrics().density); }
    private boolean blurEnabled(){ return ThemeHelper.blurEnabled(this); }
    private void applyBlur(ImageView v){
        if (Build.VERSION.SDK_INT >= 31)
            v.setRenderEffect(!blurEnabled() ? null
                : android.graphics.RenderEffect.createBlurEffect(20f, 20f,
                    android.graphics.Shader.TileMode.CLAMP));
    }

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        // Reopening always lands on the last command, even with
        // autoscroll paused. A same-process recreation (rotation/theme)
        // lands at the end only when autoscroll is on; with autoscroll
        // paused it restores the manual position instead. The saved flag
        // carries an unfinished initial positioning across a recreation
        // that happens before the first refill has been applied.
        boolean recreationInSameProcess = saved != null && mainActivityCreatedInProcess;
        mainActivityCreatedInProcess = true;
        boolean autoscroll = !getSharedPreferences("cfg", MODE_PRIVATE)
            .getBoolean("pause_scroll", false);
        // A recreation while returning from Settings (theme change) is
        // not a reopening and not a plain rotation: it must restore the
        // exact pre-Settings anchor, with bottom only for autoscroll
        // plus a new visible command (decided when rows are applied).
        if (saved != null && saved.getBoolean("settings_return_pending", false)) {
            settingsReturnPending = true;
            settingsReturnPos = saved.getInt("settings_return_pos", -1);
            settingsReturnOffset = saved.getInt("settings_return_offset", 0);
            settingsReturnEventId = saved.getString("settings_return_event_id", null);
            settingsReturnOccurrence = saved.getInt("settings_return_occurrence", 0);
            settingsReturnRowCount = saved.getInt("settings_return_row_count", 0);
            settingsReturnLastRowEventId =
                saved.getString("settings_return_last_row_event_id", null);
            initialBottomPending = false;
        } else {
            initialBottomPending = !recreationInSameProcess || autoscroll
                || (saved != null && saved.getBoolean("initial_bottom_pending", false));
        }
        ThemeHelper.applyWindow(this);
        builtDark = ThemeHelper.dark; builtAccent = ThemeHelper.accent; builtBlurEnabled = blurEnabled();
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != android.content.pm.PackageManager.PERMISSION_GRANTED) requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
        try { startForegroundService(new Intent(this, EventService.class).putExtra("user_start", true)); } catch (Exception ignored) {}

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackground(ThemeHelper.screenGradient());
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(), insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });

        // Device bar
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setClipChildren(false); header.setClipToPadding(false);
        header.setPaddingRelative(0, dp(10), dp(12), dp(6));
        GradientDrawable headerGrad = new GradientDrawable(GradientDrawable.Orientation.BOTTOM_TOP,
                ThemeHelper.headerGradient());
        header.setBackground(headerGrad);
        HorizontalScrollView devicesScroll = new HorizontalScrollView(this);
        devicesScroll.setHorizontalScrollBarEnabled(false);
        devicesScroll.setHorizontalFadingEdgeEnabled(false);
        devicesScroll.setFadingEdgeLength(0);
        devicesScroll.setOverScrollMode(View.OVER_SCROLL_NEVER);
        devicesScroll.setClipChildren(false); devicesScroll.setClipToPadding(false);
        devicesScroll.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, orr, ob) ->
            v.setClipBounds(new android.graphics.Rect(0, -dp(12), v.getWidth(), v.getHeight() + dp(12))));
        LinearLayout devicesRow = new LinearLayout(this);
        devicesRow.setOrientation(LinearLayout.HORIZONTAL);
        devicesRow.setGravity(Gravity.CENTER_VERTICAL);
        devicesRow.setPaddingRelative(dp(12), 0, 0, 0);
        devicesScroll.addView(devicesRow);
        LinearLayout agentItem = new LinearLayout(this);
        agentItem.setOrientation(LinearLayout.HORIZONTAL);
        agentItem.setGravity(Gravity.CENTER_VERTICAL);
        devicesRow.addView(agentItem);
        header.addView(devicesScroll, new LinearLayout.LayoutParams(0, -2, 1));
        FrameLayout avatarBox = new FrameLayout(this);
        avatarBox.setClipToOutline(true);
        avatarBox.setOutlineProvider(new ViewOutlineProvider(){
            @Override public void getOutline(View view, Outline outline){ outline.setOval(0,0,view.getWidth(),view.getHeight()); }
        });
        avatarImg = new ImageView(this);
        int avId = getResources().getIdentifier("ic_agent", "drawable", getPackageName());
        if (avId != 0) avatarImg.setImageResource(avId);
        avatarImg.setScaleType(ImageView.ScaleType.CENTER_CROP);
        avatarImg.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        avatarBox.addView(avatarImg, new FrameLayout.LayoutParams(-1,-1));
        agentItem.addView(avatarBox, new LinearLayout.LayoutParams(dp(46), dp(46)));
        LinearLayout nameBox = new LinearLayout(this);
        nameBox.setOrientation(LinearLayout.VERTICAL);
        nameBox.setPaddingRelative(dp(12),0,0,0);
        TextView name = new TextView(this);
        agentNameView = name; name.setText(agentName()); name.setTextColor(ThemeHelper.dark ? Color.WHITE : Color.BLACK); name.setTextSize(17);
        name.setTypeface(Typeface.DEFAULT_BOLD); name.setSingleLine(true);
        name.setEllipsize(TextUtils.TruncateAt.END);
        int nameMaxDp=Math.max(90,Math.min(220,getResources().getConfiguration().screenWidthDp-170));
        name.setMaxWidth(dp(nameMaxDp));
        LinearLayout statusRow = new LinearLayout(this);
        statusRow.setOrientation(LinearLayout.HORIZONTAL);
        statusRow.setGravity(Gravity.CENTER_VERTICAL);
        statusDot = new View(this);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(9), dp(9));
        dotLp.setMarginEnd(dp(6));
        statusRow.addView(statusDot, dotLp);
        statusText = new TextView(this);
        statusText.setTextColor(ThemeHelper.secondary); statusText.setTextSize(13);
        statusText.setSingleLine(true); statusText.setEllipsize(TextUtils.TruncateAt.END);
        statusText.setMaxWidth(dp(nameMaxDp));
        statusRow.addView(statusText);
        nameBox.addView(name); nameBox.addView(statusRow);
        FrameLayout nameBubble = new FrameLayout(this);
        nameBubble.setClipToOutline(true);
        nameBubble.setOutlineProvider(new ViewOutlineProvider(){
            @Override public void getOutline(View view, Outline outline){
                outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), dp(999));
            }
        });
        nameBlurBg = new ImageView(this);
        nameBlurBg.setScaleType(ImageView.ScaleType.FIT_XY);
        applyBlur(nameBlurBg);
        nameBubble.addView(nameBlurBg, new FrameLayout.LayoutParams(-1, -1));
        GradientDrawable nameGlass = new GradientDrawable();
        nameGlass.setShape(GradientDrawable.RECTANGLE);
        nameGlass.setCornerRadius(dp(999));
        nameGlass.setColor(ThemeHelper.glass);
        nameBubble.setBackground(nameGlass);
        nameBox.setPaddingRelative(dp(14), dp(4), dp(16), dp(4));
        nameBubble.addView(nameBox);
        nameBubbleView = nameBubble;
        LinearLayout.LayoutParams nameLp = new LinearLayout.LayoutParams(-2, -2);
        nameLp.setMarginStart(dp(10)); nameLp.setMarginEnd(dp(5));
        agentItem.addView(nameBubble, nameLp);
        nameBubble.setContentDescription(getString(R.string.agent_actions));
        nameBubble.setOnLongClickListener(v -> { showAgentMenu(); return true; });
        nameBubble.setOnClickListener(v -> showAgentMenu());
        focusRing(nameBubble, nameGlass);
        makeDraggable(nameBubble, "name_pos");
        clientsRow = new LinearLayout(this);
        clientsRow.setOrientation(LinearLayout.HORIZONTAL);
        clientsRow.setGravity(Gravity.CENTER_VERTICAL);
        devicesRow.addView(clientsRow);
        FrameLayout gearBubble = new FrameLayout(this);
        gearBubble.setClipToOutline(true);
        gearBubble.setOutlineProvider(new ViewOutlineProvider(){
            @Override public void getOutline(View view, Outline outline){ outline.setOval(0,0,view.getWidth(),view.getHeight()); }
        });
        gearBlurBg = new ImageView(this);
        gearBlurBg.setScaleType(ImageView.ScaleType.FIT_XY);
        applyBlur(gearBlurBg);
        gearBubble.addView(gearBlurBg, new FrameLayout.LayoutParams(-1, -1));
        GradientDrawable bubble = new GradientDrawable();
        bubble.setShape(GradientDrawable.OVAL);
        bubble.setColor(ThemeHelper.glass);
        gearBubble.setBackground(bubble);
        gearBubbleView = gearBubble;
        ImageView gear = new ImageView(this);
        gear.setImageResource(R.drawable.ic_settings_qs); gear.setColorFilter(ThemeHelper.dark ? Color.WHITE : Color.BLACK);
        gear.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        gear.setPadding(0, 0, 0, 0);
        FrameLayout.LayoutParams gearInner = new FrameLayout.LayoutParams(dp(26), dp(26));
        gearInner.gravity = Gravity.CENTER;
        gearBubble.addView(gear, gearInner);
        gearBubble.setOnClickListener(v -> gear.animate().rotationBy(180f).setDuration(350)
                .withEndAction(this::showSettings).start());
        gearBubble.setContentDescription(getString(R.string.open_settings));
        focusRing(gearBubble, bubble);
        LinearLayout.LayoutParams gearLp = new LinearLayout.LayoutParams(dp(37), dp(37));
        gearLp.setMarginStart(dp(10));
        header.addView(gearBubble, gearLp);
        gearBubble.post(() -> {
            android.graphics.Rect r = new android.graphics.Rect();
            gearBubble.getHitRect(r); int extra = dp(6);
            r.left -= extra; r.top -= extra; r.right += extra; r.bottom += extra;
            ((View) gearBubble.getParent()).setTouchDelegate(
                new android.view.TouchDelegate(r, gearBubble));
        });
        makeDraggable(gearBubble, "gear_pos");

        // Glass search capsule
        LinearLayout capsule = new LinearLayout(this);
        capsule.setOrientation(LinearLayout.HORIZONTAL);
        capsule.setGravity(Gravity.CENTER_VERTICAL);
        GradientDrawable glass = new GradientDrawable();
        glass.setShape(GradientDrawable.RECTANGLE);
        glass.setCornerRadius(dp(999));
        glass.setColor(ThemeHelper.glass);
        capsule.setBackgroundColor(Color.TRANSPARENT);
        capsule.setPaddingRelative(dp(16), 0, dp(16), 0);
        capsule.setMinimumHeight(dp(42));
        ImageView lupa = new ImageView(this);
        lupa.setImageResource(R.drawable.ic_search); lupa.setColorFilter(ThemeHelper.secondary);
        lupa.setScaleType(ImageView.ScaleType.CENTER);
        lupa.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams lupaLp = new LinearLayout.LayoutParams(dp(20), dp(20));
        lupaLp.setMarginEnd(dp(10));
        capsule.addView(lupa, lupaLp);
        search = new EditText(this);
        search.setHint(getString(R.string.search_hint));
        search.setContentDescription(getString(R.string.search_hint));
        search.setHintTextColor(ThemeHelper.secondary);
        search.setTextColor(ThemeHelper.text);
        search.setTextSize(14);
        search.setSingleLine(true);
        search.setPadding(0, 0, 0, 0);
        search.setGravity(Gravity.CENTER_VERTICAL);
        search.setBackgroundColor(Color.TRANSPARENT); ThemeHelper.styleTextInput(search);
                capsule.addView(search, new LinearLayout.LayoutParams(0, -1, 1));
        LinearLayout.LayoutParams capLp = new LinearLayout.LayoutParams(-1, dp(42));
        capLp.setMargins(dp(12), dp(4), dp(12), dp(6));


        list = new ListView(this);
        list.setOverScrollMode(View.OVER_SCROLL_NEVER);
        list.setBackgroundColor(ThemeHelper.bg);
        list.setDivider(null);
        list.setDividerHeight(0);
        list.setSelector(new ColorDrawable(Color.TRANSPARENT)); ThemeHelper.styleScrollable(list);
        adapter = new BaseAdapter(){
            public int getCount(){ return rows.size(); }
            public Object getItem(int p){ return rows.get(p); }
            public long getItemId(int p){ return p; }
            public View getView(int p, View convert, ViewGroup parent){
                TextView tv = convert instanceof TextView ? (TextView)convert : new TextView(MainActivity.this);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setTextSize(getSharedPreferences("cfg",MODE_PRIVATE).getInt("text_size",13));
                tv.setLineSpacing(0, 1.0f);
                tv.setBackgroundColor(ThemeHelper.bg);
                tv.setPaddingRelative(dp(12), 0, dp(12), 0);
                Row row = rows.get(p);
                tv.setText(row.text);
                tv.setTextDirection(View.TEXT_DIRECTION_LTR);
                tv.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
                tv.setContentDescription(row.e == null ? null
                    : "adb " + row.e.command);
                return tv;
            }
        };
        list.setAdapter(adapter);
        installLongPressCopy();
        list.setPadding(0, dp(114), 0, 0);
        list.setClipToPadding(false);
        FrameLayout stage = new FrameLayout(this);
        stage.setClipChildren(false); stage.setClipToPadding(false);
        stage.addView(list, new FrameLayout.LayoutParams(-1, -1));
        FrameLayout capsuleWrap = new FrameLayout(this);
        capsuleWrap.setClipToOutline(true);
        capsuleWrap.setOutlineProvider(new ViewOutlineProvider(){
            @Override public void getOutline(View view, Outline outline){
                outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), dp(999));
            }
        });
        capsuleWrap.setBackground(glass);
        blurBg = new ImageView(this);
        blurBg.setScaleType(ImageView.ScaleType.FIT_XY);
        applyBlur(blurBg);
        capsuleWrap.addView(blurBg, new FrameLayout.LayoutParams(-1, -1));
        capsuleWrap.addView(capsule, new FrameLayout.LayoutParams(-1, -1));
        capsuleView = capsuleWrap;
        final float[] searchStart = new float[2];
        search.setOnTouchListener((v, ev) -> {
            switch (ev.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    searchStart[0] = ev.getRawX(); searchStart[1] = ev.getRawY();
                    capsuleWrap.animate().scaleX(0.97f).scaleY(0.97f).setDuration(120).start();
                    break;
                case MotionEvent.ACTION_MOVE: {
                    float dx = ev.getRawX() - searchStart[0], dy = ev.getRawY() - searchStart[1];
                    float max = dp(28);
                    capsuleWrap.setTranslationX((float) ((1 - 1 / (0.05 * Math.abs(dx) / max + 1)) * max) * Math.signum(dx));
                    capsuleWrap.setTranslationY((float) ((1 - 1 / (0.05 * Math.abs(dy) / max + 1)) * max) * Math.signum(dy));
                    updateBlur();
                    break;
                }
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    capsuleWrap.animate().translationX(0).translationY(0).scaleX(1f).scaleY(1f)
                        .setDuration(420)
                        .setInterpolator(new android.view.animation.OvershootInterpolator(1.6f))
                        .withEndAction(this::updateBlur).start();
                    break;
            }
            return false;
        });
        capsuleWrap.setMinimumHeight(dp(42));
        LinearLayout topOverlay = new LinearLayout(this);
        topOverlay.setOrientation(LinearLayout.VERTICAL);
        topOverlay.setClipChildren(false); topOverlay.setClipToPadding(false);
        topOverlay.addView(header, new LinearLayout.LayoutParams(-1, -2));
        topOverlay.addView(capsuleWrap, capLp);
        FrameLayout.LayoutParams overlayLp = new FrameLayout.LayoutParams(-1, -2);
        overlayLp.gravity = Gravity.TOP | Gravity.CENTER_HORIZONTAL;
        stage.addView(topOverlay, overlayLp);
        topOverlay.bringToFront();
        stage.addOnLayoutChangeListener((v, l, top, r, b, ol, ot, orr, ob) -> {
            int stageWidth = r - l;
            int contentWidth = Math.min(stageWidth, dp(840));
            FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) topOverlay.getLayoutParams();
            if (lp.width != contentWidth) { lp.width = contentWidth; topOverlay.setLayoutParams(lp); }
            int side = Math.max(0, (stageWidth - contentWidth) / 2);
            int listTop = topOverlay.getHeight() + dp(6);
            if (list.getPaddingLeft() != side || list.getPaddingRight() != side
                    || list.getPaddingTop() != listTop)
                list.setPadding(side, listTop, side, 0);
        });
        FrameLayout downBubble = new FrameLayout(this);
        downBubble.setClipToOutline(true);
        downBubble.setOutlineProvider(new ViewOutlineProvider(){
            @Override public void getOutline(View view, Outline outline){ outline.setOval(0,0,view.getWidth(),view.getHeight()); }
        });
        downBlurBg = new ImageView(this);
        downBlurBg.setScaleType(ImageView.ScaleType.FIT_XY);
        applyBlur(downBlurBg);
        downBubble.addView(downBlurBg, new FrameLayout.LayoutParams(-1, -1));
        GradientDrawable downGlass = new GradientDrawable();
        downGlass.setShape(GradientDrawable.OVAL);
        downGlass.setColor(ThemeHelper.glass);
        downBubble.setBackground(downGlass);
        TextView downArrow = new TextView(this);
        downArrow.setText("↓"); downArrow.setTextColor(ThemeHelper.text); downArrow.setTextSize(20);
        downArrow.setGravity(Gravity.CENTER); downArrow.setIncludeFontPadding(false);
        FrameLayout.LayoutParams downInner = new FrameLayout.LayoutParams(dp(26), dp(26));
        downInner.gravity = Gravity.CENTER;
        downBubble.addView(downArrow, downInner);
        downBubble.setVisibility(View.GONE);
        downBubble.setContentDescription(getString(R.string.scroll_to_bottom));
        focusRing(downBubble, downGlass);
        downArrow.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        downBubble.setOnClickListener(v -> { if (!rows.isEmpty()) list.setSelection(rows.size() - 1); });
        downBubbleView = downBubble;
        FrameLayout.LayoutParams downLp = new FrameLayout.LayoutParams(dp(44), dp(44));
        downLp.gravity = Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL;
        downLp.setMarginEnd(0); downLp.bottomMargin = dp(20);
        stage.addView(downBubble, downLp);
        makeDraggable(downBubble, "down_pos");
        list.setOnScrollListener(new AbsListView.OnScrollListener(){
            public void onScrollStateChanged(AbsListView v, int st){}
            public void onScroll(AbsListView v, int first, int visible, int total){
                boolean atBottom = total == 0 || first + visible >= total;
                downBubble.setVisibility(atBottom ? View.GONE : View.VISIBLE);
            }
        });
        blurListener = () -> { updateBlur(); return true; };
        list.getViewTreeObserver().addOnPreDrawListener(blurListener);
        stage.post(this::updateBlur);
        root.addView(stage, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(root);
        hiddenClients = java.util.Collections.unmodifiableSet(new java.util.HashSet<>(
            getSharedPreferences("cfg", MODE_PRIVATE)
                .getStringSet("hidden_clients", new java.util.HashSet<>())));
        // A previous instance's onDestroy closed the root shell;
        // re-prove the grant before root features start again.
        startRootFeaturesIfGranted();
        if (saved != null) {
            pendingRestoreSearch = saved.getString("search_text", null);
            if (!initialBottomPending && !settingsReturnPending) {
                pendingRestorePos = saved.getInt("list_pos", -1);
                pendingRestoreOffset = saved.getInt("list_offset", 0);
            }
            if (pendingRestoreSearch != null) search.setText(pendingRestoreSearch);
        }

        search.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence s,int a,int b,int c){}
            public void onTextChanged(CharSequence s,int a,int b,int c){
                searchHandler.removeCallbacksAndMessages(null);
                searchHandler.postDelayed(() -> refill(), 150);
            }
            public void afterTextChanged(Editable s){}
        });
        storeListener = e -> runOnUiThread(() -> { refill(); refreshStatus(); });
        Store.get(this).listeners.add(storeListener);
        refill(); refreshStatus();
        statusTimer = new Runnable() {
            public void run() { refreshStatus(); refillHandler.postDelayed(this, 5000); }
        };
        refillHandler.postDelayed(statusTimer, 5000);
    }

    private static android.content.ClipData sensitiveClip(String label, String text){
        android.content.ClipData clip = ClipData.newPlainText(label, text);
        android.os.PersistableBundle extras = new android.os.PersistableBundle();
        extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
        clip.getDescription().setExtras(extras);
        return clip;
    }
    private void installLongPressCopy(){
        final Handler h = refillHandler;
        final int slop = dp(32);
        final float[] down = new float[2];
        final Store.Event[] target = new Store.Event[1];
        final boolean[] onCommand = new boolean[1];
        final Runnable copy = () -> {
            if (target[0] == null) return;
            list.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
            final Store.Event ev = target[0];
            android.content.ClipboardManager cm =
                (android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) {
                if (onCommand[0]) {
                    cm.setPrimaryClip(sensitiveClip("adb_command", "adb " + ev.command));
                    Toast.makeText(this, getString(R.string.command_copied), Toast.LENGTH_SHORT).show();
                } else {
                    new Thread(() -> {
                        String out = Store.get(this).fullOutput(ev);
                        final boolean truncated = out.length() > 500000;
                        final String clip = truncated ? out.substring(0, 500000) : out;
                        runOnUiThread(() -> {
                            if (isDestroyed()) return;
                            cm.setPrimaryClip(sensitiveClip("adb_output", clip));
                            Toast.makeText(this, truncated ? getString(R.string.output_copied_truncated) : getString(R.string.output_copied), Toast.LENGTH_SHORT).show();
                        });
                    }).start();
                }
            }
            target[0] = null;
        };
        // Accessibility/keyboard path: the item long-click action
        // (TalkBack) copies the command, same as touch long-press.
        list.setOnItemLongClickListener((parent, view, pos, id) -> {
            if (pos < 0 || pos >= rows.size()) return false;
            android.content.ClipboardManager cm =
                (android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            if (cm == null) return false;
            cm.setPrimaryClip(sensitiveClip("adb_command",
                "adb " + rows.get(pos).e.command));
            Toast.makeText(this, getString(R.string.command_copied), Toast.LENGTH_SHORT).show();
            return true;
        });
        list.setOnTouchListener((view, ev) -> {
            switch(ev.getActionMasked()){
                case MotionEvent.ACTION_DOWN: {
                    // The user taking over the list wins over any
                    // in-flight refill repositioning / Settings restore.
                    userScrollGeneration++;
                    if (activityResumed) settingsReturnPending = false;
                    down[0]=ev.getX(); down[1]=ev.getY();
                    int pos = list.pointToPosition((int)ev.getX(), (int)ev.getY());
                    target[0] = (pos >= 0 && pos < rows.size()) ? rows.get(pos).e : null;
                    onCommand[0] = true;
                    if (target[0] != null) {
                        int childIdx = pos - list.getFirstVisiblePosition();
                        View child = (childIdx >= 0 && childIdx < list.getChildCount())
                            ? list.getChildAt(childIdx) : null;
                        if (child instanceof TextView) {
                            TextView tv = (TextView) child;
                            android.text.Layout layout = tv.getLayout();
                            CharSequence text = rows.get(pos).text;
                            int nl = text.toString().indexOf('\n');
                            if (layout != null && nl >= 0) {
                                int cmdLastLine = layout.getLineForOffset(nl);
                                int cmdBottom = layout.getLineBottom(cmdLastLine) + tv.getPaddingTop();
                                float yInChild = ev.getY() - child.getTop();
                                onCommand[0] = yInChild <= cmdBottom;
                            } else if (nl < 0) {
                                onCommand[0] = true;
                            }
                        }
                    }
                    h.removeCallbacks(copy);
                    if (target[0] != null) h.postDelayed(copy, 1000);
                    return false;
                }
                case MotionEvent.ACTION_MOVE:
                    if (Math.abs(ev.getX()-down[0])>slop || Math.abs(ev.getY()-down[1])>slop) {
                        h.removeCallbacks(copy); target[0]=null;
                    }
                    return false;
                default:
                    h.removeCallbacks(copy); target[0]=null;
                    return false;
            }
        });
    }


    /** This device's CGNAT address on the active VPN interface, if any.
     *  Interface scanning is deliberately not used: Wi-Fi or mobile data
     *  can also carry CGNAT addresses and must not be treated as ours. */
    private String ownPrivateNetworkIp() {
        try {
            android.net.ConnectivityManager cm = (android.net.ConnectivityManager)
                getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return "";
            for (android.net.Network n : cm.getAllNetworks()) {
                android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                android.net.LinkProperties lp = cm.getLinkProperties(n);
                if (caps == null || lp == null
                        || !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) continue;
                for (android.net.LinkAddress la : lp.getLinkAddresses()) {
                    java.net.InetAddress a = la.getAddress();
                    if (a != null && (EventService.isCgnat(a) || EventService.isUla(a))) return a.getHostAddress();
                }
            }
        } catch (Exception ignored) {}
        return "";
    }
    // One established adbd socket from ss. Identity/peerIp are
    // normalized (::ffff:a.b.c.d -> a.b.c.d, compressed IPv6); local
    // and peer keep the raw endpoints exactly as ss reports them,
    // preserving the real address family and local port for
    // SockDestroy.
    static class AdbdSocket {
        final String identity, local, peer, peerIp;
        AdbdSocket(String identity, String local, String peer, String peerIp) {
            this.identity = identity; this.local = local;
            this.peer = peer; this.peerIp = peerIp;
        }
    }
    // Every established adbd socket in an ss snapshot, as a list: a
    // map keyed by peer identity would collapse two sockets sharing
    // a peer endpoint, and disconnect verification must account for
    // all of them. unparsedAdbd marks an adbd line whose endpoints
    // could not be parsed/validated (unknown format, zone id, bad
    // port): such a socket exists but cannot be attributed, so no
    // disconnect may claim success from "zero matching pairs" while
    // it is present.
    static class AdbdSnapshot {
        final java.util.List<AdbdSocket> sockets = new java.util.ArrayList<>();
        boolean unparsedAdbd;
    }
    static AdbdSnapshot parseAdbdSnapshot(String out){
        AdbdSnapshot snap = new AdbdSnapshot();
        if (out == null) { snap.unparsedAdbd = true; return snap; }
        java.util.regex.Pattern ep = java.util.regex.Pattern.compile("^(?:\\[([0-9a-fA-F:.]+)\\]|([0-9.]+)):([0-9]+)$");
        for (String line : out.split("\n")) {
            if (!line.contains("\"adbd\"")) continue;
            java.util.List<String> found = new java.util.ArrayList<>();
            for (String part : line.trim().split("\\s+"))
                if (ep.matcher(part).matches()) found.add(part);
            if (found.size() != 2) { snap.unparsedAdbd = true; continue; }
            String local = found.get(0), peerRaw = found.get(1);
            String[] localEp = parseEndpoint(local);
            String[] peerEp = parseEndpoint(peerRaw);
            int localPort = -1, peerPort = -1;
            try {
                if (localEp != null) localPort = Integer.parseInt(localEp[1]);
                if (peerEp != null) peerPort = Integer.parseInt(peerEp[1]);
            } catch (Exception ignored) {}
            String nip = peerEp == null ? null : Store.normalizeIp(peerEp[0]);
            if (localEp == null || peerEp == null || nip == null
                    || Store.normalizeIp(localEp[0]) == null
                    || localPort < 1 || localPort > 65535
                    || peerPort < 1 || peerPort > 65535) {
                snap.unparsedAdbd = true;
                continue;
            }
            String identity = nip.contains(":") ? "[" + nip + "]:" + peerPort : nip + ":" + peerPort;
            snap.sockets.add(new AdbdSocket(identity, local, peerRaw, nip));
        }
        return snap;
    }
    static boolean isLoopbackIp(String normalizedIp) {
        return normalizedIp != null
            && (normalizedIp.startsWith("127.") || "::1".equals(normalizedIp));
    }
    // Client-bubble view of the snapshot: identity -> raw endpoints.
    static java.util.Map<String,String[]> parseAdbdEndpoints(String out){
        java.util.Map<String,String[]> map = new java.util.TreeMap<>();
        for (AdbdSocket s : parseAdbdSnapshot(out).sockets)
            map.put(s.identity, new String[]{s.local, s.peer});
        return map;
    }
    private void startClientsPoll(){
        if (!rootEnabled() || clientsRunning) return; clientsRunning = true;
        final int gen = clientsGen; clientsThread = new Thread(() -> {
            int ticks = 0;
            while (clientsRunning && gen == clientsGen && rootEnabled()) {
                String out = "";
                try {
                    out = RootShell.get().exec(
                        "ss -tnp state established; echo __SS_RC__$?");
                } catch (Exception ignored) {}
                if (!out.contains("__SS_RC__0")) {
                    // A failed read is unknown state, never "no clients":
                    // keep the last snapshot and let its freshness expire.
                    try { Thread.sleep(3000); } catch (Exception ignored) {}
                    continue;
                }
                AdbdSnapshot snap = parseAdbdSnapshot(out);
                java.util.Map<String,String[]> endpoints = new java.util.TreeMap<>();
                for (AdbdSocket s : snap.sockets)
                    endpoints.put(s.identity, new String[]{s.local, s.peer});
                java.util.Set<String> found = new java.util.TreeSet<>(endpoints.keySet());
                clientEndpoints = new java.util.concurrent.ConcurrentHashMap<>(endpoints);
                clientsPollKnown = true;
                clientsPollMs = System.currentTimeMillis();
                clientsPollUnparsedAdbd = snap.unparsedAdbd;
                if (found.equals(lastClients)) {
                    try { Thread.sleep(3000); } catch (Exception ignored) {}
                    if (++ticks < 5) continue;
                    ticks = 0;
                } else ticks = 0;
                lastClients = java.util.Collections.unmodifiableSet(new java.util.TreeSet<>(found));
                final java.util.List<String> clients = new java.util.ArrayList<>(found);
                runOnUiThread(() -> {
                    if (clientsRow == null) return;
                    clientsRow.removeAllViews();
                    for (Object[] pair : clientBubbles) {
                        if (pair.length > 0 && pair[0] instanceof ImageView) ((ImageView) pair[0]).setImageDrawable(null);
                        if (pair.length > 2 && pair[2] instanceof Bitmap) ((Bitmap) pair[2]).recycle();
                    }
                    clientBubbles.clear();
                    final String ownIp = ownPrivateNetworkIp();
                    for (String c : clients) { if (hiddenClients.contains(c)) continue; if ((c.startsWith("127.0.0.1:") || c.startsWith("[::1]:")) || (!ownIp.isEmpty() && (c.startsWith(ownIp + ":") || c.startsWith("[" + ownIp + "]:")))) continue; String mip = Store.get(MainActivity.this).agentIp; if (!mip.isEmpty() && (c.startsWith(mip + ":") || c.startsWith("[" + mip + "]:"))) continue;
                        FrameLayout item = new FrameLayout(MainActivity.this); item.setTag(c);
                        item.setPadding(0, 0, 0, 0);
                        FrameLayout chip = new FrameLayout(MainActivity.this);
                        chip.setClipToOutline(true);
                        chip.setOutlineProvider(new ViewOutlineProvider(){
                            @Override public void getOutline(View view, Outline outline){ outline.setOval(0,0,view.getWidth(),view.getHeight()); }
                        });
                        ImageView chipBlur = new ImageView(MainActivity.this);
                        chipBlur.setScaleType(ImageView.ScaleType.FIT_XY);
                        applyBlur(chipBlur);
                        chip.addView(chipBlur, new FrameLayout.LayoutParams(-1, -1));
                        GradientDrawable bg = new GradientDrawable();
                        bg.setShape(GradientDrawable.OVAL); bg.setColor(ThemeHelper.glass);
                        chip.setBackground(bg);
                        TextView icon = new TextView(MainActivity.this);
                        icon.setText("ADB"); icon.setTextColor(ThemeHelper.text); icon.setTextSize(13);
                        icon.setTypeface(Typeface.DEFAULT_BOLD); icon.setGravity(Gravity.CENTER);
                        chip.addView(icon, new FrameLayout.LayoutParams(-1, -1));
                        clientBubbles.add(new Object[]{chipBlur, chip, null});
                        FrameLayout.LayoutParams chipLp = new FrameLayout.LayoutParams(dp(46), dp(46));
                        chipLp.gravity = Gravity.CENTER;
                        item.addView(chip, chipLp);
                        item.setLayoutParams(new LinearLayout.LayoutParams(dp(56), dp(46)));
                        final String client = c;
                        item.setContentDescription(getString(R.string.client_actions, client));
                        item.setFocusable(true);
                        item.setOnFocusChangeListener((v,focused)->
                            bg.setStroke(dp(focused?3:0),focused?ThemeHelper.accent:Color.TRANSPARENT));
                        item.setOnLongClickListener(v -> { showClientMenu(client); return true; });
                        item.setOnClickListener(v -> showClientMenu(client));
                        icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
                        final Runnable[] timer = new Runnable[1];
                        final float[] chipStart = new float[2];
                        item.setOnTouchListener((v, ev) -> {
                            if (ev.getAction() == MotionEvent.ACTION_DOWN) {
                                chipStart[0] = ev.getRawX(); chipStart[1] = ev.getRawY();
                                chip.animate().scaleX(0.889f).scaleY(0.889f).setDuration(120).start();
                                timer[0] = () -> showClientMenu(client);
                                refillHandler.postDelayed(timer[0], 1000);
                            } else if (ev.getAction() == MotionEvent.ACTION_MOVE) {
                                float dx = ev.getRawX() - chipStart[0], dy = ev.getRawY() - chipStart[1];
                                if (Math.abs(dx) > dp(6) || Math.abs(dy) > dp(6)) {
                                    if (timer[0] != null) refillHandler.removeCallbacks(timer[0]);
                                }
                                float max = dp(28);
                                float rx = (float) ((1 - 1 / (0.05 * Math.abs(dx) / max + 1)) * max) * Math.signum(dx);
                                float ry = (float) ((1 - 1 / (0.05 * Math.abs(dy) / max + 1)) * max) * Math.signum(dy);
                                chip.setTranslationX(rx); chip.setTranslationY(ry);
                                double dist = Math.hypot(rx, ry);
                                float stretch = 1f + 0.2f * (float) Math.min(1, dist / max);
                                float axis = (float) (Math.abs(dx) / (Math.abs(dx) + Math.abs(dy) + 0.001));

                                float sx = 0.889f * (1f + (stretch - 1f) * (2f * axis - 1f));

                                float sy = 0.889f * (1f + (stretch - 1f) * (1f - 2f * axis));

                                chip.setScaleX(sx); chip.setScaleY(sy);
                                updateBlur();
                            } else if (ev.getAction() == MotionEvent.ACTION_UP
                                    || ev.getAction() == MotionEvent.ACTION_CANCEL) {
                                if (timer[0] != null) refillHandler.removeCallbacks(timer[0]);
                                chip.animate().translationX(0).translationY(0).scaleX(1f).scaleY(1f)
                                    .setDuration(420)
                                    .setInterpolator(new android.view.animation.OvershootInterpolator(1.6f))
                                    .withEndAction(this::updateBlur).start();
                            }
                            return true;
                        });
                        clientsRow.addView(item);
                    }
                });
                try { Thread.sleep(3000); } catch (Exception ignored) {}
            }
        }, "clients-poll"); clientsThread.start();
    }

    private String agentName(){ return Store.get(this).displayAgentName(); }
    private String avatarKey = "";
    private void refreshAvatar(boolean working) {
        if (avatarImg == null) return;
        Store st = Store.get(this);
        // A failed identity reset tombstones leftover media: never
        // show it again until a reset succeeds or a fresh identity
        // is accepted, even if the opt-in is (back) on.
        boolean allowed = getSharedPreferences("cfg", MODE_PRIVATE)
            .getBoolean("allow_agent_identity", false)
            && !st.identityResetFailed();
        String kind = working ? "working" : "idle";
        String key = allowed ? kind + ":" + st.identityHash(kind) + ":" + st.identityHash("logo") : "generic";
        if (key.equals(avatarKey)) return;
        avatarKey = key;
        try {
            android.graphics.drawable.Drawable old = avatarImg.getDrawable();
            if (old instanceof android.graphics.drawable.Animatable)
                ((android.graphics.drawable.Animatable) old).stop();
            java.io.File anim = st.identityFile(kind);
            java.io.File logo = st.identityFile("logo");
            if (allowed && anim.isFile() && Build.VERSION.SDK_INT >= 28) {
                android.graphics.drawable.Drawable d = android.graphics.ImageDecoder.decodeDrawable(
                    android.graphics.ImageDecoder.createSource(anim));
                avatarImg.setImageDrawable(d);
                if (d instanceof android.graphics.drawable.Animatable)
                    ((android.graphics.drawable.Animatable) d).start();
            } else if (allowed && logo.isFile()) {
                android.graphics.Bitmap b = android.graphics.BitmapFactory.decodeFile(logo.getAbsolutePath());
                if (b != null) { avatarImg.setImageBitmap(b); return; }
                avatarImg.setImageResource(R.drawable.ic_agent);
            } else {
                avatarImg.setImageResource(R.drawable.ic_agent);
            }
        } catch (Exception e) {
            try { avatarImg.setImageResource(R.drawable.ic_agent); } catch (Exception ignored) {}
        }
    }
    private boolean validIp(String ip){
        return Store.validIp(ip);
    }
    private static void drainLimited(java.io.InputStream in) throws Exception {
        byte[] buf = new byte[8192];
        long total = 0; int n;
        while ((n = in.read(buf)) > 0) {
            total += n;
            if (total > 1024 * 1024) { in.close(); return; }
        }
    }
    /** Drain stdout, capturing the root shell's own PID from the
     *  marker line rootCmd prints before the command runs. Only
     *  the first line is trusted: it is emitted by the shell
     *  itself before any command output exists, so command output
     *  cannot spoof a PID for killTree to kill as root. This
     *  avoids reflecting on the hidden Process "pid" field, which
     *  has no public API 26 equivalent (Process.pid() is not an
     *  API 26 method). If the marker never arrives (su prompt
     *  never granted, shell banner first, shell failed to start),
     *  shellPid stays 0 and killTree falls back to
     *  destroyForcibly() on the direct su process only. */
    private static void drainCapturingShellPid(
            java.io.InputStream in,
            java.util.concurrent.atomic.AtomicLong shellPid)
            throws Exception {
        String prefix = "ADB_AGENT_MONITOR_PID=";
        StringBuilder first = new StringBuilder();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            if (first.length() >= 64) {
                // Not the marker line; drain the rest as usual.
                drainLimited(in);
                return;
            }
            first.append((char) b);
        }
        String line = first.toString().trim();
        if (line.startsWith(prefix)) {
            try {
                long pid = Long.parseLong(
                    line.substring(prefix.length()));
                if (pid > 1 && pid <= Integer.MAX_VALUE)
                    shellPid.set(pid);
            } catch (NumberFormatException ignored) {}
        }
        drainLimited(in);
    }
    /** Shell snippet destroying one exact socket pair. Prefers
     *  the native helper packaged as lib/<abi>/libsockdestroy.so
     *  (extracted because extractNativeLibs=true, executed
     *  directly as root, no ART VM startup); falls back to the
     *  Java helper through app_process when the binary is missing
     *  or cannot be executed (shell exit 126/127). A kernel-level
     *  result (exit 0/2/3) is not retried: the ss verification
     *  afterwards decides success either way. Endpoints are
     *  already parser-validated literals; the native library
     *  directory is accepted only if it is a plain absolute path
     *  with no quoting or traversal characters. */
    private String destroySocketCmd(String[] peer, String[] local) {
        String args = "'" + peer[0] + "' '" + peer[1] + "' '"
            + local[0] + "' '" + local[1] + "'";
        String javaCmd = "CLASSPATH=$APK app_process /system/bin "
            + "org.adbagentmonitor.SockDestroy " + args;
        String dir = getApplicationInfo().nativeLibraryDir;
        if (dir == null || !dir.matches("/[A-Za-z0-9_./-]+")
                || dir.contains(".."))
            return javaCmd + " || true";
        String bin = dir + "/libsockdestroy.so";
        return "{ if [ -x '" + bin + "' ]; then '" + bin + "' "
            + args + "; rc=$?; "
            + "if [ $rc -eq 126 ] || [ $rc -eq 127 ]; then "
            + javaCmd + "; fi; else " + javaCmd + "; fi; } || true";
    }
    /** Kill a timed-out one-shot root command and its descendants.
     *  The shell PID comes from the marker the shell printed
     *  itself (see drainCapturingShellPid), never from reflection
     *  on hidden Process internals. Fallback, when root was
     *  turned off meanwhile, no marker was captured, or the kill
     *  script itself fails: destroyForcibly() (API 26+) on the
     *  direct su process only -- descendants it already spawned
     *  may then survive, which SECURITY.md states explicitly. */
    private void killTree(java.lang.Process pr,
            java.util.concurrent.atomic.AtomicLong shellPid) {
        try {
            long pid = shellPid.get();
            if (rootEnabled() && pid > 1 && pid <= Integer.MAX_VALUE) {
                // Same verified tree kill as the persistent
                // session (SIGSTOP rounds, starttime rechecks,
                // awk /proc collection); the old recursive
                // pgrep kill -9 had none of those safeguards.
                Runtime.getRuntime().exec(new String[]{"su","-c",
                    RootShell.killTreeScript(pid)})
                    .waitFor(3, java.util.concurrent.TimeUnit.SECONDS);
            }
        } catch (Exception ignored) {}
        pr.destroyForcibly();
    }
    private void rootCmd(String cmd, String okMsg){ rootCmd(cmd, okMsg, null, null); }
    private void rootCmd(String cmd, String okMsg, Runnable onSuccess){
        rootCmd(cmd, okMsg, onSuccess, null);
    }
    private void rootCmd(String cmd, String okMsg, Runnable onSuccess, Runnable onFailure){
        rootCmd(cmd, okMsg, onSuccess, onFailure, null, null);
    }
    // Idempotent variant: a script may exit 2 when its pre-check verifies
    // the desired state was already achieved (nothing left to do). That
    // is a neutral success with alreadyMsg, never operation_failed.
    private void rootCmd(String cmd, String okMsg, Runnable onSuccess, Runnable onFailure,
                         String alreadyMsg, Runnable onAlready){
        if (!rootEnabled()) {
            Toast.makeText(this, getString(R.string.root_required), Toast.LENGTH_SHORT).show();
            if (onFailure != null) onFailure.run();
            return;
        }
        new Thread(() -> {
            int code = -1;
            try {
                // Re-check inside the thread: root may have been
                // turned off between the UI check above and this
                // thread running; never spawn su after opt-out.
                if (!rootEnabled()) throw new java.io.IOException("root disabled");
                // The shell reports its own PID as the first
                // stdout line, before the command runs, so a
                // timeout can kill the whole tree without
                // reflecting on hidden Process internals. The
                // command's exit status is unchanged: it is still
                // the last command the shell runs.
                java.util.concurrent.atomic.AtomicLong shellPid =
                    new java.util.concurrent.atomic.AtomicLong(0);
                String markedCmd =
                    "printf 'ADB_AGENT_MONITOR_PID=%s\\n' \"$$\"; " + cmd;
                java.lang.Process pr = Runtime.getRuntime().exec(
                    new String[]{"su","-c",markedCmd});
                Thread drainOut = new Thread(() -> {
                    try {
                        drainCapturingShellPid(
                            pr.getInputStream(), shellPid);
                    } catch (Exception ignored) {}
                });
                Thread drainErr = new Thread(() -> {
                    try { drainLimited(pr.getErrorStream()); } catch (Exception ignored) {}
                });
                drainOut.start(); drainErr.start();
                if (!pr.waitFor(20, java.util.concurrent.TimeUnit.SECONDS)) {
                    killTree(pr, shellPid);
                    pr.waitFor(2, java.util.concurrent.TimeUnit.SECONDS);
                } else code = pr.exitValue();
                drainOut.join(1000); drainErr.join(1000);
            } catch (Exception ignored) {}
            final int c = code;
            runOnUiThread(() -> {
                boolean already = c == 2 && alreadyMsg != null;
                if (c == 0 && onSuccess != null) onSuccess.run();
                if (already && onAlready != null) onAlready.run();
                if (c != 0 && !already && onFailure != null) onFailure.run();
                Toast.makeText(this,
                    c == 0 ? okMsg : already ? alreadyMsg
                        : getString(R.string.operation_failed), Toast.LENGTH_SHORT).show();
            });
        }).start();
    }
    private boolean agentConnectedFresh() {
        Store st = Store.get(this);
        if (st.connected && st.lastSeenMs > 0
                && System.currentTimeMillis() - st.lastSeenMs > 45000)
            st.connected = false;
        return st.connected;
    }
    private boolean clientsPollFresh() {
        return clientsPollKnown
            && System.currentTimeMillis() - clientsPollMs <= 10000;
    }
    private boolean adbdChildrenFresh() {
        return adbdChildrenKnown
            && System.currentTimeMillis() - adbdChildrenMs <= 5000;
    }
    private boolean agentEndpointKnown() {
        String ip = Store.get(this).agentIp;
        if (!validIp(ip)) return false;
        for (String client : clientEndpoints.keySet())
            if (client.startsWith(ip + ":") || client.startsWith("[" + ip + "]:"))
                return true;
        return false;
    }
    private void forgetAgentEndpoints() {
        String ip = Store.get(this).agentIp;
        clientEndpoints.keySet().removeIf(client ->
            client.startsWith(ip + ":") || client.startsWith("[" + ip + "]:"));
        if (lastClients != null) lastClients = java.util.Collections.unmodifiableSet(new java.util.TreeSet<>(clientEndpoints.keySet()));
    }
    // Menu applicability. Unknown state (root on but no fresh poll/watcher
    // snapshot yet) keeps the action available so execution can verify
    // for real; known-achieved state disables it. With root off, only
    // the agent's own reported state is known, and an action that is
    // still needed stays available to explain the root opt-in.
    /** Target IP in the exact form the awk normalizer below
     *  produces: dotted IPv4, or IPv6 expanded to 8 hex groups
     *  without leading zeros. Comparing expanded forms makes
     *  textual IPv6 variants (compression, leading zeros,
     *  ::ffff:a.b.c.d vs a.b.c.d) compare equal. */
    static String awkTargetIp(String normalizedIp) {
        if (normalizedIp == null) return "";
        if (!normalizedIp.contains(":")) return normalizedIp;
        try {
            byte[] b = java.net.InetAddress.getByName(normalizedIp).getAddress();
            if (b.length == 4)
                return (b[0] & 0xff) + "." + (b[1] & 0xff) + "."
                    + (b[2] & 0xff) + "." + (b[3] & 0xff);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 8; i++) {
                if (i > 0) sb.append(':');
                sb.append(Integer.toHexString(
                    ((b[2*i] & 0xff) << 8) | (b[2*i+1] & 0xff)));
            }
            return sb.toString();
        } catch (Exception e) {
            return normalizedIp.toLowerCase(java.util.Locale.ROOT);
        }
    }
    /** awk program that succeeds (exit 0) only when a relevant
     *  socket is still present in ss output: an exact local+peer
     *  pair from the snapshot (any process: a reused pair is not
     *  proof of disconnect), or an adbd socket that is relevant to
     *  the operation -- every adbd socket when allAdbd (disconnect
     *  all), otherwise any adbd socket whose normalized peer IP is
     *  targetIp, on any port, so a reconnected/replacement socket
     *  of the same client/agent fails verification. An adbd line
     *  whose endpoints cannot be parsed also counts as present:
     *  it cannot be attributed, so absence is unverifiable.
     *  Endpoints/target come from the parsers above, whose regexes
     *  admit no quotes. */
    static String relevantPresentAwk(java.util.List<String[]> pairs,
                                     String targetIp, boolean allAdbd) {
        StringBuilder cond = new StringBuilder();
        for (String[] pair : pairs) {
            if (cond.length() > 0) cond.append(" || ");
            cond.append("(l==\"").append(pair[0]).append("\" && p==\"")
                .append(pair[1]).append("\")");
        }
        if (cond.length() == 0) cond.append("0");
        String target = awkTargetIp(Store.normalizeIp(targetIp));
        return "awk 'BEGIN{all=" + (allAdbd ? "1" : "0")
            + ";target=\"" + target + "\"}"
            + "function hexv(s,v,i){v=0;for(i=1;i<=length(s);i++)"
            + "v=v*16+(index(\"0123456789abcdef\",substr(s,i,1))-1);return v}"
            + "function norm(ep,ip,rest,n,i,head,tail,hc,tc,gc,grp,out,dot,prefix){"
            + "ip=ep;sub(/:[0-9]+$/,\"\",ip);sub(/^\\[/,\"\",ip);sub(/\\]$/,\"\",ip);ip=tolower(ip);"
            + "if(ip !~ /:/)return ip;"
            + "if(ip ~ /^::ffff:/){rest=substr(ip,8);"
            + "if(rest ~ /^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$/)return rest;"
            + "if(rest ~ /^[0-9a-f]+:[0-9a-f]+$/){n=split(rest,AA,\":\");"
            + "return int(hexv(AA[1])/256) \".\" (hexv(AA[1])%256) \".\" "
            + "int(hexv(AA[2])/256) \".\" (hexv(AA[2])%256)}}"
            + "if(ip ~ /\\.[0-9]+$/){dot=ip;sub(/^.*:/,\"\",dot);"
            + "prefix=substr(ip,1,length(ip)-length(dot)-1);n=split(dot,AA,\".\");"
            + "if(n==4)ip=prefix \":\" sprintf(\"%x:%x\",AA[1]*256+AA[2],AA[3]*256+AA[4])}"
            + "gc=0;"
            + "if(index(ip,\"::\")){head=substr(ip,1,index(ip,\"::\")-1);"
            + "tail=substr(ip,index(ip,\"::\")+2);"
            + "hc=(head==\"\"?0:split(head,HA,\":\"));tc=(tail==\"\"?0:split(tail,TA,\":\"));"
            + "for(i=1;i<=hc;i++)GA[++gc]=HA[i];"
            + "for(i=hc+tc+1;i<=8;i++)GA[++gc]=\"0\";"
            + "for(i=1;i<=tc;i++)GA[++gc]=TA[i]}"
            + "else gc=split(ip,GA,\":\");"
            + "out=\"\";for(i=1;i<=gc;i++){grp=GA[i];sub(/^0+/,\"\",grp);"
            + "if(grp==\"\")grp=\"0\";out=out (i>1?\":\":\"\") grp}"
            + "return out}"
            + "{l=\"\";p=\"\";n=0;"
            + "for(i=1;i<=NF;i++)if($i~/^(\\[[0-9a-fA-F:.]+\\]|[0-9.]+):[0-9]+$/){"
            + "n++;if(l==\"\")l=$i;else if(p==\"\")p=$i}"
            + "if($0 ~ /\"adbd\"/){if(n!=2)f=1;else if(all)f=1;"
            + "else if(target!=\"\" && norm(p)==target)f=1}"
            + "if(n>=2 && (" + cond + "))f=1} END{exit !f}'";
    }
    /** Short SHA-256 fingerprint of an adb_keys line's key blob, so
     *  keys sharing a comment/name can be told apart in the forget
     *  chooser. Falls back to hashing the whole line. */

    /** Verification script: success only when no relevant socket
     *  (see relevantPresentAwk) remains in ss established, retried
     *  for a few seconds (socket teardown is not instant; a single
     *  sleep-1 check reported failure while already disconnected).
     *  destroyCmds, when given, is retried while a relevant socket
     *  remains. ss failure is a real failure. Zero snapshot pairs
     *  is fine here: the target/all check still has to pass. */
    static String verifyPairsGoneScript(java.util.List<String[]> pairs,
                                        String destroyCmds,
                                        String targetIp, boolean allAdbd) {
        StringBuilder sb = new StringBuilder();
        if (destroyCmds != null && !destroyCmds.isEmpty())
            sb.append(destroyCmds).append("; ");
        sb.append("for d in 0 0.2 0.3 0.5 1 1 2; do [ $d = 0 ] || sleep $d; ")
          .append("out=$(ss -tnp state established) || exit 1; ")
          .append("printf '%s\\n' \"$out\" | ")
          .append(relevantPresentAwk(pairs, targetIp, allAdbd))
          .append(" || exit 0; ");
        if (destroyCmds != null && !destroyCmds.isEmpty())
            sb.append("{ ").append(destroyCmds).append("; }; ");
        sb.append("done; exit 1");
        return sb.toString();
    }
    /** Stop script: snapshot adbd descendants as pid:starttime, kill
     *  only PIDs whose starttime still matches (no PID-reuse kill),
     *  and verify gone, zombie (state Z, awaiting reap by adbd), or
     *  reused by a different process. None present = exit 2.
     *  Descendants are collected by one POSIX awk invocation over
     *  /proc/<pid>/stat (adbd roots matched by comm, stat parsed
     *  after the last ") ", starttime field 20 of the remainder),
     *  with no pgrep dependency. */
    static String stopAdbdScript() {
        return "start_of(){ awk '{sub(/^.*\\) /,\"\"); print $20}' /proc/$1/stat 2>/dev/null; }; "
            + "state_of(){ awk '{sub(/^.*\\) /,\"\"); print $1}' /proc/$1/stat 2>/dev/null; }; "
            + "collect(){ set --; for f in /proc/[0-9]*/stat; do [ -f \"$f\" ] && set -- \"$@\" \"$f\"; done; [ $# -gt 0 ] || return 0; awk 'BEGIN{for(i=1;i<ARGC;i++){f=ARGV[i];if((getline line<f)<=0){close(f);continue}close(f);split(f,fp,\"/\");pid=fp[3];if(pid!~/^[0-9]+$/)continue;if(!match(line,/.*\\) /))continue;rest=substr(line,RLENGTH+1);split(rest,rf,\" \");ppid[pid]=rf[2];start[pid]=rf[20];comm[pid]=substr(line,index(line,\"(\")+1,RLENGTH-index(line,\"(\")-2);kids[rf[2]]=kids[rf[2]]\" \"pid}sp=0;for(pid in comm)if(comm[pid]==\"adbd\"){isroot[pid]=1;queued[pid]=1;st[++sp]=pid;sf[sp]=0}count=0;while(sp>0){pid=st[sp];flag=sf[sp];sp--;if(flag){if(!(pid in isroot)){print pid\":\"start[pid];if(++count>=4096)exit}}else{st[++sp]=pid;sf[sp]=1;m=split(kids[pid],ch,\" \");for(j=m;j>=1;j--){c=ch[j];if(c!=\"\"&&!(c in queued)){queued[c]=1;st[++sp]=c;sf[sp]=0}}}}}' \"$@\"; }; "
            + "targets=\"$(collect)\"; "
            + "[ -n \"$(echo $targets)\" ] || exit 2; "
            + "for t in $targets; do pid=${t%%:*}; st=${t#*:}; "
            + "[ \"$(start_of $pid)\" = \"$st\" ] && kill -9 $pid 2>/dev/null; done; "
            + "for i in 1 2 3 4 5; do sleep 1; alive=0; "
            + "for t in $targets; do pid=${t%%:*}; st=${t#*:}; "
            + "if [ -d /proc/$pid ] && [ \"$(start_of $pid)\" = \"$st\" ] "
            + "&& [ \"$(state_of $pid)\" != \"Z\" ]; then alive=1; fi; done; "
            + "[ $alive = 0 ] && exit 0; done; exit 1";
    }
    static String keyFingerprint(String line) {
        try {
            String blob = line.trim().split("\\s+")[0];
            byte[] raw;
            try { raw = android.util.Base64.decode(blob, android.util.Base64.DEFAULT); }
            catch (Exception bad) { raw = line.getBytes(java.nio.charset.StandardCharsets.UTF_8); }
            byte[] h = java.security.MessageDigest.getInstance("SHA-256").digest(raw);
            StringBuilder b = new StringBuilder("SHA256 ");
            for (int i = 0; i < 16; i++) {
                if (i > 0) b.append(':');
                b.append(String.format(java.util.Locale.ROOT, "%02x", h[i]));
            }
            return b.toString();
        } catch (Exception e) { return ""; }
    }
    private boolean disconnectAgentApplicable() {
        // Disconnecting the agent also enables the reconnection
        // block: without it the agent's
        // next ordinary command would silently reconnect the socket
        // that was just destroyed. So "already disconnected but
        // block off" is still actionable.
        if (!Store.get(this).blockedAll) return true;
        if (agentConnectedFresh()) return true;
        if (!rootEnabled()) return false;
        if (agentEndpointKnown()) return true;
        // A fresh poll with an unparsed adbd line, or a non-loopback
        // adbd peer that is not the known agent IP, is not proof the
        // agent transport is gone (the stored IP may be stale):
        // keep the action available so execution re-verifies.
        if (clientsPollFresh() && (clientsPollUnparsedAdbd
                || ambiguousAdbdPresent(
                    Store.normalizeIp(Store.get(this).agentIp))))
            return true;
        return !clientsPollFresh() && validIp(Store.get(this).agentIp);
    }
    // True when the last client poll saw a non-loopback adbd peer
    // other than the known agent IP: with zero agent-IP sockets
    // that peer could be the agent on a stale/changed IP, so it is
    // ambiguous relevant transport, not proof of disconnect.
    private boolean ambiguousAdbdPresent(String normalizedAgentIp) {
        for (String client : clientEndpoints.keySet()) {
            String[] ep = parseEndpoint(client);
            if (ep == null) return true;
            String nip = Store.normalizeIp(ep[0]);
            if (nip == null) return true;
            if (!nip.equals(normalizedAgentIp) && !isLoopbackIp(nip))
                return true;
        }
        return false;
    }
    private boolean disconnectAllAlreadyAchieved() {
        // The desired state includes the reconnect block, so "no clients
        // but block off" is not achieved yet and stays actionable.
        // Without root no adbd socket state is known, so "all
        // disconnected" is never claimed from agent state alone.
        if (!Store.get(this).blockedAll || agentConnectedFresh()) return false;
        if (!rootEnabled()) return false;
        return clientsPollFresh() && clientEndpoints.isEmpty()
            && !clientsPollUnparsedAdbd;
    }
    private boolean stopProcessesApplicable() {
        if (Store.get(this).executingCount() > 0) return true;
        if (!rootEnabled()) return false;
        if (adbdChildrenFresh()) return hasAdbdChildren;
        return true;
    }
    private boolean stopProcessesAlreadyAchieved() {
        if (Store.get(this).executingCount() > 0) return false;
        if (!rootEnabled()) return true;
        return adbdChildrenFresh() && !hasAdbdChildren;
    }
    private void toastAlready(int msg) {
        Toast.makeText(this, getString(msg), Toast.LENGTH_SHORT).show();
    }
    // A failed agent disconnect must not erase a presence that was
    // fresh when it started: restore it (with its original
    // lastSeen, so the 45 s expiry still applies) unless a newer
    // presence already re-marked it. The block stays on either way.
    private void restorePresenceIfFailed(boolean wasConnected,
                                         long wasLastSeenMs) {
        Store st = Store.get(this);
        if (wasConnected && st.lastSeenMs == 0) {
            st.connected = true;
            st.lastSeenMs = wasLastSeenMs;
        }
        refreshStatus();
    }
    // Disconnects the adbd connections whose peer is the agent IP, using
    // the real local endpoint (IP and port) ss reports at that moment,
    // and enables the reconnection block first (persisted with commit)
    // so the disconnect sticks until an explicit allow_connect.
    // Success requires verified absence of relevant adbd transport,
    // never merely "zero pairs matched the stored IP": with zero
    // agent-IP sockets, success only when ss shows no non-loopback
    // adbd peer at all and no unparsed adbd line (a remaining
    // non-loopback peer could be the agent on a stale/changed IP),
    // or when the agent was already disconnected and blocked before
    // this invocation. With agent-IP sockets present, every one is
    // destroyed and ss must then show no adbd socket from that IP
    // on any port. An ss failure is success only in that same
    // already-disconnected-and-blocked state.
    private void disconnectAgent(){
        Store st0 = Store.get(this);
        boolean wasBlocked = st0.blockedAll;
        boolean wasConnected = agentConnectedFresh();
        final long wasLastSeenMs = st0.lastSeenMs;
        if (!wasBlocked && !st0.setBlockedAll(true, System.currentTimeMillis())) {
            toastAlready(R.string.operation_failed);
            return;
        }
        st0.connected = false; st0.lastSeenMs = 0; refreshStatus();
        if (!rootEnabled()) {
            // The block is on even without root; only destroying an
            // existing socket needs root.
            toastAlready(wasConnected
                ? R.string.root_required : R.string.operation_success);
            refreshStatus();
            return;
        }
        final String agentIp = Store.normalizeIp(Store.get(this).agentIp);
        if (agentIp == null) {
            toastAlready(wasConnected
                ? R.string.no_agent_ip : R.string.operation_success);
            refreshStatus();
            return;
        }
        new Thread(() -> {
            String out = "";
            try {
                out = RootShell.get().exec(
                    "ss -tnp state established; echo __SS_RC__$?");
            } catch (Exception ignored) {}
            if (!out.contains("__SS_RC__0")) {
                // Already disconnected + blocked is success even when
                // ss cannot be read; error only for a real unknown.
                // wasConnected was captured before connected was
                // cleared above, so it cannot be masked by that.
                runOnUiThread(() -> {
                    if (wasBlocked && !wasConnected
                            && !agentConnectedFresh()) {
                        Store st = Store.get(this);
                        st.connected = false; st.clearActive();
                        forgetAgentEndpoints(); refreshStatus();
                        toastAlready(R.string.operation_success);
                    } else {
                        restorePresenceIfFailed(wasConnected, wasLastSeenMs);
                        toastAlready(R.string.operation_failed);
                    }
                });
                return;
            }
            AdbdSnapshot snap = parseAdbdSnapshot(out);
            StringBuilder cmds = new StringBuilder("APK=$(pm path org.adbagentmonitor | cut -d: -f2)");
            java.util.List<String[]> pairs = new java.util.ArrayList<>();
            java.util.Set<String> seenPairs = new java.util.HashSet<>();
            boolean ambiguous = snap.unparsedAdbd;
            for (AdbdSocket s : snap.sockets) {
                if (!s.peerIp.equals(agentIp)) {
                    if (!isLoopbackIp(s.peerIp)) ambiguous = true;
                    continue;
                }
                if (!seenPairs.add(s.local + "|" + s.peer)) continue;
                String[] local = parseEndpoint(s.local);
                String[] peer = parseEndpoint(s.peer);
                // Parser already validated both endpoints; the raw
                // peer may be ::ffff:a.b.c.d, which SockDestroy
                // expands back to the AF_INET6 form ss reported.
                cmds.append("; ").append(destroySocketCmd(peer, local));
                pairs.add(new String[]{s.local, s.peer});
            }
            if (pairs.isEmpty()) {
                final boolean ambiguousF = ambiguous;
                runOnUiThread(() -> {
                    if (ambiguousF && !(wasBlocked && !wasConnected
                            && !agentConnectedFresh())) {
                        // Zero matching pairs, but relevant adbd
                        // transport may remain: do not clear active
                        // state or claim success. The block stays on.
                        restorePresenceIfFailed(wasConnected, wasLastSeenMs);
                        toastAlready(R.string.operation_failed);
                        return;
                    }
                    Store st = Store.get(this);
                    st.connected = false; st.lastSeenMs = 0; st.clearActive();
                    forgetAgentEndpoints(); refreshStatus();
                    toastAlready(R.string.operation_success);
                });
                return;
            }
            runOnUiThread(() -> rootCmd(
                verifyPairsGoneScript(pairs, cmds.toString(), agentIp, false),
                getString(R.string.operation_success),
                () -> { Store st = Store.get(this); st.connected = false; st.clearActive(); forgetAgentEndpoints(); refreshStatus(); },
                () -> restorePresenceIfFailed(wasConnected, wasLastSeenMs)));
        }).start();
    }
    // Disconnect everyone and enable the reconnect block. Idempotent: if
    // the block is already on and ss verifies no established adbd
    // connection, adbd is not restarted again and blockedAt is left
    // untouched. Zero parsed pairs is success only when ss also has
    // no unparsed adbd line; otherwise adbd is restarted and success
    // requires ss to then show no established adbd socket at all
    // (loopback included), so a missed/reconnected socket is not a
    // false success. If verification fails the block stays on, which
    // is the safe side.
    private void disconnectAll(){
        if (disconnectAllAlreadyAchieved()) {
            toastAlready(R.string.all_already_disconnected);
            return;
        }
        Store st = Store.get(this);
        boolean wasBlocked = st.blockedAll;
        if (!wasBlocked && !st.setBlockedAll(true, System.currentTimeMillis())) {
            // Block could not be persisted: do not restart adbd and
            // do not claim a disconnect that would not stick.
            toastAlready(R.string.operation_failed);
            return;
        }
        if (!rootEnabled()) {
            // Reconnection block is active even without root; only killing
            // existing adbd sockets needs root.
            toastAlready(R.string.root_required);
            refreshStatus();
            return;
        }
        Runnable verified = () -> {
            Store s = Store.get(this);
            s.connected = false; s.clearActive();
            clientEndpoints.clear();
            lastClients = java.util.Collections.emptySet();
            clientsPollKnown = true; clientsPollMs = System.currentTimeMillis();
            clientsPollUnparsedAdbd = false;
            refreshStatus();
        };
        // Snapshot every adbd socket first (list, not identity map,
        // so duplicates sharing a peer are all accounted for).
        new Thread(() -> {
            String out = "";
            try {
                out = RootShell.get().exec(
                    "ss -tnp state established; echo __SS_RC__$?");
            } catch (Exception ignored) {}
            if (!out.contains("__SS_RC__0")) {
                runOnUiThread(() -> {
                    if (wasBlocked && !agentConnectedFresh()
                            && clientsPollFresh() && clientEndpoints.isEmpty()
                            && !clientsPollUnparsedAdbd) {
                        verified.run();
                        toastAlready(R.string.all_already_disconnected);
                    } else {
                        toastAlready(R.string.operation_failed);
                        refreshStatus();
                    }
                });
                return;
            }
            AdbdSnapshot snap = parseAdbdSnapshot(out);
            java.util.List<String[]> pairs = new java.util.ArrayList<>();
            java.util.Set<String> seenPairs = new java.util.HashSet<>();
            for (AdbdSocket s : snap.sockets)
                if (seenPairs.add(s.local + "|" + s.peer))
                    pairs.add(new String[]{s.local, s.peer});
            if (pairs.isEmpty() && !snap.unparsedAdbd) {
                // ss verifies no established adbd transport at all;
                // agent presence alone (event channel) with the
                // block now on does not make this a false success.
                runOnUiThread(() -> {
                    verified.run();
                    toastAlready(wasBlocked
                        ? R.string.all_already_disconnected
                        : R.string.all_disconnected);
                });
                return;
            }
            runOnUiThread(() -> rootCmd(
                "setprop ctl.restart adbd; "
                    + verifyPairsGoneScript(pairs, null, null, true),
                getString(R.string.all_disconnected), verified,
                this::refreshStatus,
                getString(R.string.all_already_disconnected), verified));
        }).start();
    }
    // Honest scope: Android does not attribute adbd child processes to
    // individual clients, so this cannot stop only the agent's command.
    // It stops the adbd child processes present at execution time, and
    // says so before doing it. The script snapshots those PIDs first:
    // none present is already-achieved (exit 2, neutral toast, nothing
    // killed); otherwise success requires every snapshot PID gone. A
    // process that starts after the snapshot is neither killed nor a
    // failure of this invocation.
    private void stopAdbdProcesses(){
        if (stopProcessesAlreadyAchieved()) {
            toastAlready(R.string.no_active_adbd_processes);
            return;
        }
        if (!rootEnabled()) {
            toastAlready(R.string.root_required);
            return;
        }
        AlertDialog.Builder confirm = new AlertDialog.Builder(this, ThemeHelper.dialogTheme());
        confirm.setTitle(getString(R.string.menu_stop_command));
        confirm.setMessage(getString(R.string.stop_command_message));
        confirm.setPositiveButton(getString(R.string.menu_stop_command), (cd, cw) -> {
            // Re-check at confirmation time: the command may have ended
            // while the dialog was open.
            if (stopProcessesAlreadyAchieved()) {
                toastAlready(R.string.no_active_adbd_processes);
                return;
            }
            if (!rootEnabled()) {
                toastAlready(R.string.root_required);
                return;
            }
            Runnable verified = () -> {
                Store.get(this).clearActive();
                hasAdbdChildren = false; adbdChildrenKnown = true;
                adbdChildrenMs = System.currentTimeMillis();
                refreshStatus();
            };
            rootCmd(stopAdbdScript(),
                getString(R.string.command_stopped), verified, null,
                getString(R.string.no_active_adbd_processes), verified);
        });
        confirm.setNegativeButton(getString(R.string.cancel), null);
        ThemeHelper.showDialog(confirm);
    }
    private void showAgentMenu(){
        AlertDialog.Builder b = new AlertDialog.Builder(this, ThemeHelper.dialogTheme());
        b.setTitle(agentName());
        String[] items = new String[]{getString(R.string.menu_disconnect_agent),
            getString(R.string.menu_stop_command), getString(R.string.menu_disconnect_all)};
        // Disabled, not hidden, when the state is already achieved, so
        // the menu shape stays stable and the reason is visible.
        final boolean[] enabled = new boolean[]{disconnectAgentApplicable(),
            stopProcessesApplicable(), !disconnectAllAlreadyAchieved()};
        ArrayAdapter<String> menuAdapter = new ArrayAdapter<String>(
                this, android.R.layout.simple_list_item_1, items) {
            @Override public boolean areAllItemsEnabled() { return false; }
            @Override public boolean isEnabled(int position) { return enabled[position]; }
            @Override public View getView(int position, View convert, ViewGroup parent) {
                View v = super.getView(position, convert, parent);
                v.setEnabled(enabled[position]);
                v.setAlpha(enabled[position] ? 1f : 0.38f);
                return v;
            }
        };
        b.setAdapter(menuAdapter, (d, which) -> {
            if (which == 0) {
                // Disconnecting the agent also enables the reconnect
                // block (see disconnectAgent), so the socket cannot
                // silently reconnect. A stale menu racing a disconnect
                // is already-achieved, never an error.
                if (!disconnectAgentApplicable()) {
                    toastAlready(R.string.operation_success);
                    return;
                }
                disconnectAgent();
            } else if (which == 2) {
                disconnectAll();
            } else {
                stopAdbdProcesses();
            }
        });
        ThemeHelper.showDialog(b);
    }
    static String[] parseEndpoint(String client){
        if (client == null) return null;
        if (client.startsWith("[")) {
            int close = client.indexOf("]:");
            if (close <= 1) return null;
            return new String[]{client.substring(1, close), client.substring(close + 2)};
        }
        int last = client.lastIndexOf(':');
        if (last <= 0 || last == client.length() - 1) return null;
        return new String[]{client.substring(0, last), client.substring(last + 1)};
    }
    private void showClientMenu(String client){
        String[] endpoint = parseEndpoint(client);
        String ip = endpoint == null ? "" : endpoint[0];
        String port = endpoint == null ? "" : endpoint[1];
        AlertDialog.Builder b = new AlertDialog.Builder(this, ThemeHelper.dialogTheme());
        b.setTitle(client);
        b.setItems(new String[]{getString(R.string.forget_client),getString(R.string.hide_client),getString(R.string.disconnect_client)}, (d, which) -> {
            if (which == 0) {
                if (!rootEnabled()) {
                    Toast.makeText(this, getString(R.string.root_required), Toast.LENGTH_SHORT).show();
                    return;
                }
                new Thread(() -> {
                    java.util.List<String> names = new java.util.ArrayList<>();
                    java.util.List<String> keyLines = new java.util.ArrayList<>();
                    try {
                        String keys = RootShell.get().exec("cat /data/misc/adb/adb_keys");
                        for (String line : keys.split("\n")) {
                            if (line.trim().isEmpty()) continue;
                            String[] parts = line.trim().split("\\s+");
                            String keyName = parts.length > 1 ? parts[parts.length-1] : getString(R.string.unnamed_adb_key);
                            names.add(keyName + "\n" + keyFingerprint(line.trim()));
                            keyLines.add(line.trim());
                        }
                    } catch (Exception ignored) {}
                    runOnUiThread(() -> {
                        if (names.isEmpty()) {
                            Toast.makeText(this, getString(R.string.no_adb_keys), Toast.LENGTH_SHORT).show();
                            return;
                        }
                        AlertDialog.Builder kb = new AlertDialog.Builder(this, ThemeHelper.dialogTheme());
                        kb.setTitle(getString(R.string.forget_client_choose_key));
                        kb.setItems(names.toArray(new String[0]), (kd, ki) -> {
                            String b64 = android.util.Base64.encodeToString(
                                keyLines.get(ki).getBytes(java.nio.charset.StandardCharsets.UTF_8),
                                android.util.Base64.NO_WRAP);
                            rootCmd("exec 9>/data/misc/adb/.adb_keys.lock; flock -x 9 || exit 4; "
                                  + "trap 'rm -f /data/misc/adb/.adb_keys.tmp' EXIT; "
                                  + "line=$(printf '%s' " + b64 + " | base64 -d); "
                                  + "f=/data/misc/adb/adb_keys; t=/data/misc/adb/.adb_keys.tmp; "
                                  + "h1=$(sha256sum $f); "
                                  + "count=$(grep -Fxc \"$line\" $f); "
                                  + "[ \"$count\" = 0 ] && exit 2; "
                                  + "[ \"$count\" = 1 ] || exit 3; "
                                  + "{ grep -Fxv \"$line\" $f > $t || [ $? -eq 1 ]; } && "
                                  + "chown $(stat -c %u:%g $f) $t && chmod $(stat -c %a $f) $t && "
                                  + "chcon $(ls -Z $f | awk '{print $1}') $t && "
                                  + "[ \"$(stat -c %u:%g:%a $t)\" = \"$(stat -c %u:%g:%a $f)\" ] && "
                                  + "[ \"$(ls -Z $t | awk '{print $1}')\" = \"$(ls -Z $f | awk '{print $1}')\" ] && "
                                  + "[ \"$h1\" = \"$(sha256sum $f)\" ] && "
                                  + "mv $t $f && "
                                  + "! grep -Fxq \"$line\" $f && "
                                  + "setprop ctl.restart adbd && "
                                  + "for i in 1 2 3 4 5; do sleep 1; for c in /proc/[0-9]*/comm; do [ \"$(cat $c 2>/dev/null)\" = adbd ] && exit 0; done; done; exit 1",
                                  getString(R.string.client_forgotten), null, null,
                                  getString(R.string.client_forgotten), null);
                        });
                        ThemeHelper.showDialog(kb);
                    });
                }).start();
            } else if (which == 1) {
                java.util.Set<String> updatedHidden = new java.util.HashSet<>(hiddenClients);
                updatedHidden.add(client);
                hiddenClients = java.util.Collections.unmodifiableSet(updatedHidden);
                java.util.Set<String> saved = new java.util.HashSet<>(
                    getSharedPreferences("cfg", MODE_PRIVATE).getStringSet("hidden_clients", new java.util.HashSet<>()));
                saved.add(client);
                getSharedPreferences("cfg", MODE_PRIVATE).edit().putStringSet("hidden_clients", saved).apply();
                for (int i = 0; i < clientsRow.getChildCount(); i++) if (client.equals(clientsRow.getChildAt(i).getTag())) { clientsRow.removeViewAt(i); break; } Toast.makeText(this, getString(R.string.client_hidden), Toast.LENGTH_SHORT).show();
            } else {
                if (!rootEnabled()) {
                    Toast.makeText(this, getString(R.string.root_required), Toast.LENGTH_SHORT).show();
                    return;
                }
                int pnum = -1;
                try { pnum = Integer.parseInt(port); } catch (Exception ignored) {}
                if (!validIp(ip) || pnum < 1 || pnum > 65535) {
                    Toast.makeText(this, getString(R.string.invalid_client), Toast.LENGTH_SHORT).show(); return;
                }
                // Re-read ss at action time: the bubble snapshot may
                // be stale. Success requires no adbd socket from
                // this client's IP on any port (the exact pair may
                // be gone while the client reconnected on a new
                // port) and no unparsed adbd line; an ss failure is
                // failure, never "already gone". All sockets from
                // that IP are destroyed, duplicates included.
                final String clientIp = Store.normalizeIp(ip);
                new Thread(() -> {
                    String out = "";
                    try {
                        out = RootShell.get().exec(
                            "ss -tnp state established; echo __SS_RC__$?");
                    } catch (Exception ignored) {}
                    if (!out.contains("__SS_RC__0")) {
                        runOnUiThread(() -> toastAlready(R.string.operation_failed));
                        return;
                    }
                    AdbdSnapshot snap = parseAdbdSnapshot(out);
                    StringBuilder cmds = new StringBuilder(
                        "APK=$(pm path org.adbagentmonitor | cut -d: -f2)");
                    java.util.List<String[]> pairs = new java.util.ArrayList<>();
                    java.util.Set<String> seenPairs = new java.util.HashSet<>();
                    for (AdbdSocket s : snap.sockets) {
                        if (!s.peerIp.equals(clientIp)) continue;
                        if (!seenPairs.add(s.local + "|" + s.peer)) continue;
                        String[] local = parseEndpoint(s.local);
                        String[] peer = parseEndpoint(s.peer);
                        cmds.append("; ").append(destroySocketCmd(peer, local));
                        pairs.add(new String[]{s.local, s.peer});
                    }
                    if (pairs.isEmpty()) {
                        if (snap.unparsedAdbd) {
                        runOnUiThread(() -> toastAlready(R.string.operation_failed));
                            return;
                        }
                        runOnUiThread(() -> {
                            for (int i = 0; i < clientsRow.getChildCount(); i++)
                                if (client.equals(clientsRow.getChildAt(i).getTag())) {
                                    clientsRow.removeViewAt(i); break;
                                }
                            toastAlready(R.string.client_disconnected);
                        });
                        return;
                    }
                    runOnUiThread(() -> rootCmd(
                        verifyPairsGoneScript(pairs, cmds.toString(),
                            clientIp, false),
                        getString(R.string.client_disconnected),
                        () -> { for (int i = 0; i < clientsRow.getChildCount(); i++) if (client.equals(clientsRow.getChildAt(i).getTag())) { clientsRow.removeViewAt(i); break; } }));
                }).start();
            }
        });
        ThemeHelper.showDialog(b);
    }

    private final java.util.Map<String,Boolean> seenProcs = java.util.Collections.synchronizedMap(
        new java.util.LinkedHashMap<String,Boolean>(512, 0.75f, false) {
            protected boolean removeEldestEntry(java.util.Map.Entry<String,Boolean> e) { return size() > 500; }
        });
    private volatile boolean watcherRunning; private volatile int watcherGen;
    private void startAdbdWatcher(){
        if (!rootEnabled() || watcherRunning) return; watcherRunning = true;
        final int wgen = watcherGen; watcherThread = new Thread(() -> {
            boolean first = true;
            while (watcherRunning && wgen == watcherGen && rootEnabled()) {
                try {
                    String out = RootShell.get().exec(
                        "ps -A -o PID,PPID,NAME,ARGS; echo __PS_RC__$?");
                    if (!out.contains("__PS_RC__0"))
                        throw new java.io.IOException("ps failed");
                    java.util.Map<Integer,Integer> ppid = new java.util.HashMap<>();
                    java.util.Map<Integer,String> args = new java.util.HashMap<>();
                    int adbdPid = -1;
                    for (String line : out.split("\n")) {
                        String[] parts = line.trim().split("\\s+", 4);
                        if (parts.length < 3) continue;
                        try {
                            int pid = Integer.parseInt(parts[0]);
                            int parent = Integer.parseInt(parts[1]);
                            ppid.put(pid, parent);
                            args.put(pid, parts.length > 3 ? parts[3] : parts[2]);
                            if (parts[2].equals("adbd")) adbdPid = pid;
                        } catch (Exception ignored) {}
                    }
                    // Direct children are exactly what "stop processes"
                    // snapshots and verifies; no adbd means none.
                    boolean anyChild = false;
                    if (adbdPid > 0)
                        for (Integer parent : ppid.values())
                            if (parent == adbdPid) { anyChild = true; break; }
                    hasAdbdChildren = anyChild;
                    adbdChildrenKnown = true;
                    adbdChildrenMs = System.currentTimeMillis();
                    if (adbdPid > 0) {
                        for (java.util.Map.Entry<Integer,Integer> e : ppid.entrySet()) {
                            int pid = e.getKey();
                            if (pid == adbdPid) continue;
                            int cur = pid; boolean descendant = false;
                            for (int depth = 0; depth < 12; depth++) {
                                Integer parent = ppid.get(cur);
                                if (parent == null) break;
                                if (parent == adbdPid) { descendant = true; break; }
                                cur = parent;
                            }
                            if (!descendant) continue;
                            String a = args.get(pid);
                            if (a == null || a.contains("ps -A") || a.startsWith("ss ")) continue;
                            String exe = a.trim().split("\\s+")[0];
                            int slash = exe.lastIndexOf('/');
                            if (slash >= 0) exe = exe.substring(slash + 1);
                            int argCount = Math.max(0, a.trim().split("\\s+").length - 1);
                            String key = pid + "|" + exe;
                            if (seenProcs.put(key, Boolean.TRUE) == null && !first) {
                                org.json.JSONObject j = new org.json.JSONObject();
                                j.put("id", java.util.UUID.randomUUID().toString());
                                j.put("ts", new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US)
                                    .format(new java.util.Date()));
                                j.put("type", "command");
                                // Never persist full argv: it can carry
                                // tokens/paths. Executable + arg count only.
                                j.put("command", getString(R.string.adbd_process) + " " + exe
                                    + (argCount > 0 ? " (" + argCount + " args)" : ""));
                                j.put("exit", 0);
                                j.put("output", "pid=" + pid + " ppid=" + e.getValue()
                                   );
                                Store.get(MainActivity.this).add(j);
                            }
                        }
                    }
                    first = false;
                } catch (Exception ignored) {
                    try { Thread.sleep(3000); } catch (Exception ignored2) {}
                }
                try { Thread.sleep(1000); } catch (Exception ignored) {}
            }
        }, "adbd-watcher"); watcherThread.start();
    }


    private void makeDraggable(View v, String key) {
        // Elastic press feedback with bounce (own implementation): scale on press,
        // seguimiento con banda elástica y deformación, rebote al soltar.
        final float[] start = new float[2];
        final boolean[] dragged = {false};
        final Runnable[] longRun = new Runnable[1];
        v.setOnTouchListener((view, ev) -> {
            switch (ev.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    start[0] = ev.getRawX(); start[1] = ev.getRawY();
                    dragged[0] = false;
                    if ("name_pos".equals(key)) {
                        longRun[0] = this::showAgentMenu;
                        refillHandler.postDelayed(longRun[0], 1000);
                    }
                    view.animate().scaleX(0.889f).scaleY(0.889f).setDuration(120).start();
                    return true;
                case MotionEvent.ACTION_MOVE: {
                    float dx = ev.getRawX() - start[0], dy = ev.getRawY() - start[1];
                    if (Math.abs(dx) > 5 || Math.abs(dy) > 5) {
                        dragged[0] = true;
                        if (longRun[0] != null) refillHandler.removeCallbacks(longRun[0]);
                    }
                    float max = dp(28);
                    float rx = (float) ((1 - 1 / (0.05 * Math.abs(dx) / max + 1)) * max) * Math.signum(dx);
                    float ry = (float) ((1 - 1 / (0.05 * Math.abs(dy) / max + 1)) * max) * Math.signum(dy);
                    view.setTranslationX(rx);
                    view.setTranslationY(ry);
                    double dist = Math.hypot(rx, ry);
                    float stretch = 1f + 0.2f * (float) Math.min(1, dist / max);
                    float axis = (float) (Math.abs(dx) / (Math.abs(dx) + Math.abs(dy) + 0.001));

                    float sx = 0.889f * (1f + (stretch - 1f) * (2f * axis - 1f));

                    float sy = 0.889f * (1f + (stretch - 1f) * (1f - 2f * axis));

                    view.setScaleX(sx); view.setScaleY(sy);
                    updateBlur();
                    return true;
                }
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    if (longRun[0] != null) refillHandler.removeCallbacks(longRun[0]);
                    view.animate().translationX(0).translationY(0).scaleX(1f).scaleY(1f)
                        .setDuration(420)
                        .setInterpolator(new android.view.animation.OvershootInterpolator(1.6f))
                        .withEndAction(this::updateBlur).start();
                    if (!dragged[0] && ev.getActionMasked() == MotionEvent.ACTION_UP)
                        view.performClick();
                    return true;
                default:
                    return false;
            }
        });
    }
    private void updateBlur(){
        if (!blurEnabled()) return; // default: transparency only, no backdrop bitmaps
        long now = System.currentTimeMillis();
        if (now - lastBlurMs < 4) return;
        lastBlurMs = now;
        if (blurBg == null || list == null || capsuleView == null) return;
        if (list.getWidth() == 0 || capsuleView.getWidth() == 0) return;
        try {
            int scale = 4;
            fullBlurBmp = reuseBmp(fullBlurBmp, Math.max(1, list.getWidth()/scale),
                Math.max(1, list.getHeight()/scale));
            Canvas fc = new Canvas(fullBlurBmp);
            fc.scale(1f/scale, 1f/scale);
            list.draw(fc);
            int[] ll = new int[2]; list.getLocationOnScreen(ll);
            int[] cl2 = new int[2]; capsuleView.getLocationOnScreen(cl2);
            capsuleBlurBmp = cropFrom(fullBlurBmp, capsuleBlurBmp,
                cl2[0]-ll[0], cl2[1]-ll[1],
                capsuleView.getWidth(), capsuleView.getHeight(), scale);
            blurBg.setImageBitmap(capsuleBlurBmp);
            if (gearBlurBg != null && gearBubbleView != null && gearBubbleView.getWidth() > 0) {
                int[] gl = new int[2]; gearBubbleView.getLocationOnScreen(gl);
                gearBlurBmp = cropFrom(fullBlurBmp, gearBlurBmp, gl[0]-ll[0], gl[1]-ll[1],
                    gearBubbleView.getWidth(), gearBubbleView.getHeight(), scale);
                gearBlurBg.setImageBitmap(gearBlurBmp);
            }
            if (nameBlurBg != null && nameBubbleView != null && nameBubbleView.getWidth() > 0) {
                int[] nl = new int[2]; nameBubbleView.getLocationOnScreen(nl);
                nameBlurBmp = cropFrom(fullBlurBmp, nameBlurBmp, nl[0]-ll[0], nl[1]-ll[1],
                    nameBubbleView.getWidth(), nameBubbleView.getHeight(), scale);
                nameBlurBg.setImageBitmap(nameBlurBmp);
            }
            if (downBlurBg != null && downBubbleView != null
                    && downBubbleView.getVisibility() == View.VISIBLE && downBubbleView.getWidth() > 0) {
                int[] dl = new int[2]; downBubbleView.getLocationOnScreen(dl);
                downBlurBmp = cropFrom(fullBlurBmp, downBlurBmp, dl[0]-ll[0], dl[1]-ll[1],
                    downBubbleView.getWidth(), downBubbleView.getHeight(), scale);
                downBlurBg.setImageBitmap(downBlurBmp);
            }
            for (Object[] pair : new ArrayList<>(clientBubbles)) {
                ImageView cb = (ImageView) pair[0]; View cv = (View) pair[1];
                if (cv.getWidth() == 0) continue;
                int[] cl = new int[2]; cv.getLocationOnScreen(cl);
                Bitmap prev = pair.length > 2 ? (Bitmap) pair[2] : null;
                Bitmap ccrop = cropFrom(fullBlurBmp, prev, cl[0]-ll[0], cl[1]-ll[1],
                    cv.getWidth(), cv.getHeight(), scale);
                if (pair.length > 2) pair[2] = ccrop;
                cb.setImageBitmap(ccrop);
            }
        } catch (Exception ignored) {}
    }
    private boolean autoscrollEnabled() {
        return !getSharedPreferences("cfg", MODE_PRIVATE)
            .getBoolean("pause_scroll", false);
    }
    private int firstVisibleOffset() {
        if (list == null) return 0;
        View child = list.getChildAt(0);
        return child == null ? 0 : child.getTop() - list.getPaddingTop();
    }
    private static int occurrenceUpTo(List<Row> listRows, int pos) {
        if (pos < 0 || pos >= listRows.size()) return 0;
        String id = listRows.get(pos).e.id;
        int occurrence = 0;
        for (int i = 0; i < pos; i++)
            if (id != null && id.equals(listRows.get(i).e.id)) occurrence++;
        return occurrence;
    }
    private static int findAnchor(List<Row> listRows, String eventId,
                                  int occurrence, int fallbackPos) {
        if (eventId != null) {
            int seen = 0;
            for (int i = 0; i < listRows.size(); i++) {
                if (eventId.equals(listRows.get(i).e.id)) {
                    if (seen == occurrence) return i;
                    seen++;
                }
            }
        }
        if (listRows.isEmpty()) return -1;
        return Math.max(0, Math.min(fallbackPos, listRows.size() - 1));
    }
    private void positionListAtEnd() {
        if (list != null && !rows.isEmpty()) list.setSelection(rows.size() - 1);
    }
    private void positionListAtEndAfterLayout() {
        positionListAtEnd();
        if (list != null) list.post(() -> {
            if (!isDestroyed()) positionListAtEnd();
        });
    }
    private boolean settingsReturnHasNewVisibleContent(List<Row> currentRows) {
        String lastId = currentRows.isEmpty() ? null
            : currentRows.get(currentRows.size() - 1).e.id;
        return currentRows.size() != settingsReturnRowCount
            || (lastId == null ? settingsReturnLastRowEventId != null
                               : !lastId.equals(settingsReturnLastRowEventId));
    }
    private void restoreSettingsReturnPosition() {
        if (!settingsReturnPending || list == null) return;
        if (activityResumed && autoscrollEnabled()
                && settingsReturnHasNewVisibleContent(rows)) {
            positionListAtEnd();
            return;
        }
        int pos = findAnchor(rows, settingsReturnEventId,
            settingsReturnOccurrence, settingsReturnPos);
        if (pos >= 0) list.setSelectionFromTop(pos, settingsReturnOffset);
    }
    private void captureSettingsReturnAnchor() {
        if (list == null) return;
        settingsReturnPending = true;
        settingsReturnPos = list.getFirstVisiblePosition();
        settingsReturnOffset = firstVisibleOffset();
        settingsReturnEventId = settingsReturnPos >= 0 && settingsReturnPos < rows.size()
            ? rows.get(settingsReturnPos).e.id : null;
        settingsReturnOccurrence = occurrenceUpTo(rows, settingsReturnPos);
        settingsReturnRowCount = rows.size();
        settingsReturnLastRowEventId = rows.isEmpty() ? null
            : rows.get(rows.size() - 1).e.id;
    }
    private void showSettings(){
        captureSettingsReturnAnchor();
        startActivity(new Intent(this, SettingsActivity.class));
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        if (search != null) out.putString("search_text", search.getText().toString());
        if (list != null) {
            int pos = list.getFirstVisiblePosition();
            out.putInt("list_pos", pos);
            out.putInt("list_offset", firstVisibleOffset());
        }
        out.putBoolean("initial_bottom_pending", initialBottomPending);
        out.putBoolean("settings_return_pending", settingsReturnPending);
        if (settingsReturnPending) {
            out.putInt("settings_return_pos", settingsReturnPos);
            out.putInt("settings_return_offset", settingsReturnOffset);
            out.putString("settings_return_event_id", settingsReturnEventId);
            out.putInt("settings_return_occurrence", settingsReturnOccurrence);
            out.putInt("settings_return_row_count", settingsReturnRowCount);
            out.putString("settings_return_last_row_event_id",
                settingsReturnLastRowEventId);
        }
    }
    @Override protected void onPause(){
        super.onPause();
        activityResumed = false;
        if (statusTimer != null) refillHandler.removeCallbacks(statusTimer);
        clientsRunning = false; watcherRunning = false; clientsGen++; watcherGen++;
        if (clientsThread != null) clientsThread.interrupt();
        if (watcherThread != null) watcherThread.interrupt();
        // Pause the identity animation while not visible.
        if (avatarImg != null && avatarImg.getDrawable() instanceof android.graphics.drawable.Animatable)
            ((android.graphics.drawable.Animatable) avatarImg.getDrawable()).stop();
        avatarKey = "";
    }
    @Override protected void onDestroy(){
        if (blurListener != null && list != null && list.getViewTreeObserver().isAlive())
            list.getViewTreeObserver().removeOnPreDrawListener(blurListener);
        clientsRunning = false; watcherRunning = false; clientsGen++; watcherGen++;
        if (clientsThread != null) clientsThread.interrupt();
        if (watcherThread != null) watcherThread.interrupt();
        refillExecutor.shutdownNow();
        // Synchronous: close() never waits for a command, and a
        // delayed close thread could otherwise land after the
        // recreated instance reopened the shell and kill it again.
        RootShell.get().close();
        if (storeListener != null) Store.get(this).listeners.remove(storeListener);
        refillHandler.removeCallbacksAndMessages(null);
        searchHandler.removeCallbacksAndMessages(null);
        if (statusTimer != null) refillHandler.removeCallbacks(statusTimer); try { for (android.graphics.Bitmap b : new android.graphics.Bitmap[]{fullBlurBmp,capsuleBlurBmp,gearBlurBmp,nameBlurBmp,downBlurBmp}) if (b != null) b.recycle(); for (Object[] pair : clientBubbles) { if (pair.length > 0 && pair[0] instanceof ImageView) ((ImageView) pair[0]).setImageDrawable(null); if (pair.length > 2 && pair[2] instanceof Bitmap) ((Bitmap) pair[2]).recycle(); } } catch (Exception ignored) {} super.onDestroy(); }
    @Override protected void onResume(){
        super.onResume();
        activityResumed = true;
        ThemeHelper.init(this);
        if (ThemeHelper.dark!=builtDark || ThemeHelper.accent!=builtAccent || blurEnabled()!=builtBlurEnabled) { recreate(); return; }
        // Reactivate the monitor if Android 15 stopped it on timeout.
        try { startForegroundService(new Intent(this, EventService.class).putExtra("user_start", true)); } catch (Exception ignored) {}
        if (statusTimer != null) { refillHandler.removeCallbacks(statusTimer); refillHandler.postDelayed(statusTimer, 5000); }
        startRootFeaturesIfGranted();
        hiddenClients = java.util.Collections.unmodifiableSet(new java.util.HashSet<>(
            getSharedPreferences("cfg", MODE_PRIVATE)
                .getStringSet("hidden_clients", new java.util.HashSet<>())));
        if (adapter!=null){
            adapter.notifyDataSetChanged();
            // Returning from Settings: put the exact anchor back before
            // the async refill and before draw, so the page never lifts.
            // The refill then re-applies the same decision with fresh
            // rows (bottom only for autoscroll + new visible command).
            restoreSettingsReturnPosition();
            refill(); refreshStatus();
        }
    }
    private void refreshStatus(){
        Store st = Store.get(this);
        if (st.connected && st.lastSeenMs > 0
                && System.currentTimeMillis() - st.lastSeenMs > 45000) st.connected = false;
        boolean working = st.connected && st.executingCount() > 0;
        GradientDrawable dot = new GradientDrawable();
        dot.setShape(GradientDrawable.OVAL);
        dot.setColor(st.connected ? ThemeHelper.statusConnected : ThemeHelper.statusDisconnected);
        statusDot.setBackground(dot);
        statusText.setText(working ? getString(R.string.status_running) : st.connected ? getString(R.string.status_connected) : getString(R.string.status_disconnected));
        avatarImg.setVisibility(View.VISIBLE); refreshAvatar(working);
        if (agentNameView != null) agentNameView.setText("\u2066" + agentName() + "\u2069");
        if (nameBubbleView != null)
            nameBubbleView.setContentDescription(agentName() + ", " + statusText.getText()
                + ". " + getString(R.string.agent_actions));
    }

    private CharSequence format(Store.Event e, String outputChunk, boolean first){
        SpannableStringBuilder sb = new SpannableStringBuilder();
        if (first){
            String time = e.ts != null && e.ts.length() >= 19 ? e.ts.substring(11,19) : e.ts;
            int s0 = sb.length(); sb.append("[").append(time).append("] ");
            sb.setSpan(new ForegroundColorSpan(ThemeHelper.muted), s0, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            int s1 = sb.length(); sb.append("$ ");
            sb.setSpan(new ForegroundColorSpan(e.exit==0 ? ThemeHelper.promptSuccess : ThemeHelper.error), s1, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            int s2 = sb.length(); sb.append("adb \u2066").append(e.command).append("\u2069");
            sb.setSpan(new ForegroundColorSpan(ThemeHelper.text), s2, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            sb.setSpan(new StyleSpan(Typeface.BOLD), s2, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        if (outputChunk != null && !outputChunk.trim().isEmpty()){
            int s = sb.length(); sb.append("\n\u2066").append(outputChunk.trim()).append("\u2069");
            sb.setSpan(new ForegroundColorSpan(ThemeHelper.output), s, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        if (e.exit != 0){
            int s = sb.length(); sb.append("\n[exit ").append(String.valueOf(e.exit)).append("]");
            sb.setSpan(new ForegroundColorSpan(ThemeHelper.error), s, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        return sb;
    }

    /** Coalescing refill: at most one build runs at a time on a single
     *  executor; requests arriving during a build collapse into one
     *  follow-up build with the latest query. */
    private void refill(){
        if (!refillRunning.compareAndSet(false, true)) {
            refillPending.set(true);
            return;
        }
        final int seq = refillSeq.incrementAndGet();
        java.util.Locale locale = LocaleHelper.currentLocale(this);
        final String q = search.getText().toString().toLowerCase(locale);
        final boolean following = pendingRestorePos < 0 && !settingsReturnPending
            && list.getLastVisiblePosition() >= rows.size() - 1;
        final int firstPos = pendingRestorePos >= 0 ? pendingRestorePos : list.getFirstVisiblePosition();
        final int firstOffset = pendingRestorePos >= 0 ? pendingRestoreOffset : firstVisibleOffset();
        final String anchorEventId = firstPos >= 0 && firstPos < rows.size()
            ? rows.get(firstPos).e.id : null;
        final int anchorOccurrence = occurrenceUpTo(rows, firstPos);
        final int oldRowCount = rows.size();
        final String oldLastRowEventId = rows.isEmpty() ? null
            : rows.get(rows.size() - 1).e.id;
        final int scrollGen = userScrollGeneration;
        try {
            refillExecutor.execute(() -> {
              try {
                List<Row> built = new ArrayList<>();
                List<Store.Event> snapshot = Store.get(this).snapshot();
                String style = locale.toLanguageTag() + "|" + builtDark
                    + "|" + builtAccent;
                if (!style.equals(rowCacheStyle)) {
                    rowCache.clear(); rowCacheChars = 0;
                    rowCacheStyle = style;
                }
                java.util.Set<String> liveKeys = new java.util.HashSet<>();
                for (Store.Event e : snapshot){
                    if ("command_start".equals(e.type)) continue;
                    String key = e.id + "|" + e.outputRef + "|" + e.exit
                        + "|" + e.ts
                        + "|" + (e.command == null ? 0 : e.command.hashCode())
                        + "|" + (e.output == null ? 0 : e.output.hashCode())
                        + "|" + (e.output == null ? 0 : e.output.length());
                    liveKeys.add(key);
                    CachedRows entry = rowCache.get(key);
                    if (entry == null) {
                        String out = Store.get(this).fullOutput(e);
                        List<Row> eventRows = new ArrayList<>();
                        if (out.length() <= 16000){
                            eventRows.add(new Row(e, format(e, out, true)));
                        } else {
                            boolean first = true;
                            for (int i=0;i<out.length();i+=16000){
                                String chunk = out.substring(i, Math.min(out.length(), i+16000));
                                eventRows.add(new Row(e, format(e, chunk, first)));
                                first = false;
                            }
                        }
                        // Single-line query: the newline separator
                        // keeps this equivalent to searching command
                        // and output separately.
                        String searchLower = ((e.command == null ? "" : e.command)
                            + "\n" + out).toLowerCase(locale);
                        entry = new CachedRows(eventRows, searchLower,
                            searchLower.length());
                        if (entry.chars <= MAX_ROW_CACHE_CHARS) {
                            rowCache.put(key, entry);
                            rowCacheChars += entry.chars;
                            while (rowCacheChars > MAX_ROW_CACHE_CHARS
                                    && rowCache.size() > 1) {
                                java.util.Iterator<java.util.Map.Entry<String,CachedRows>> it =
                                    rowCache.entrySet().iterator();
                                java.util.Map.Entry<String,CachedRows> eldest = it.next();
                                rowCacheChars -= eldest.getValue().chars;
                                it.remove();
                            }
                        }
                    }
                    if (!q.isEmpty() && !entry.searchLower.contains(q)) continue;
                    built.addAll(entry.rows);
                }
                // Prune cleared/trimmed events so their text does
                // not linger in this cache after a clear.
                java.util.Iterator<java.util.Map.Entry<String,CachedRows>> pit =
                    rowCache.entrySet().iterator();
                while (pit.hasNext()) {
                    java.util.Map.Entry<String,CachedRows> en = pit.next();
                    if (!liveKeys.contains(en.getKey())) {
                        rowCacheChars -= en.getValue().chars;
                        pit.remove();
                    }
                }
                runOnUiThread(() -> {
                    refillRunning.set(false);
                    if (isDestroyed()) return;
                    if (seq == refillSeq.get()) {
                        rows.clear(); rows.addAll(built);
                        adapter.notifyDataSetChanged();
                        String newLastRowEventId = built.isEmpty() ? null
                            : built.get(built.size() - 1).e.id;
                        boolean visibleContentChanged = built.size() != oldRowCount
                            || (newLastRowEventId == null
                                ? oldLastRowEventId != null
                                : !newLastRowEventId.equals(oldLastRowEventId));
                        if (initialBottomPending) {
                            // Reopening (or autoscroll recreation): land
                            // on the last command once rows are applied,
                            // and again after layout settles padding.
                            positionListAtEndAfterLayout();
                            if (!refillPending.get()) initialBottomPending = false;
                            pendingRestorePos = -1;
                        } else if (settingsReturnPending) {
                            // Exact pre-Settings anchor; bottom only on
                            // return with autoscroll + new visible
                            // command. While still in Settings this
                            // keeps the anchor and stays pending.
                            restoreSettingsReturnPosition();
                            if (activityResumed && !refillPending.get())
                                settingsReturnPending = false;
                        } else if (scrollGen != userScrollGeneration) {
                            // User scrolled during the build; do not yank
                            // the page back to the captured anchor.
                            pendingRestorePos = -1;
                        } else if (pendingRestorePos >= 0) {
                            int pos = findAnchor(built, anchorEventId,
                                anchorOccurrence, firstPos);
                            if (pos >= 0) list.setSelectionFromTop(pos, firstOffset);
                            pendingRestorePos = -1;
                        } else if (autoscrollEnabled() && following
                                && visibleContentChanged) {
                            // Following the tail and a new command/output
                            // actually arrived: autoscroll to the end.
                            // A resume/presence refill with no new
                            // visible content must not lift the page.
                            positionListAtEnd();
                        } else {
                            int pos = findAnchor(built, anchorEventId,
                                anchorOccurrence, firstPos);
                            if (pos >= 0) list.setSelectionFromTop(pos, firstOffset);
                        }
                    }
                    if (refillPending.compareAndSet(true, false)) refill();
                });
              } catch (Throwable buildFailed) {
                runOnUiThread(() -> {
                    refillRunning.set(false);
                    if (refillPending.compareAndSet(true, false)) refill();
                });
              }
            });
        } catch (java.util.concurrent.RejectedExecutionException rejected) {
            refillRunning.set(false);
        }
    }
}

