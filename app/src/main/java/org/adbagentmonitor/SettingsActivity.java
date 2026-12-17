// SPDX-FileCopyrightText: 2026 trollkillerin
// SPDX-License-Identifier: GPL-3.0-only
package org.adbagentmonitor;
import android.app.*;
import android.content.*;
import android.graphics.*;
import android.os.*;
import android.view.*;
import android.widget.*;

public class SettingsActivity extends Activity {
    // Palette snapshot: see MainActivity. Another activity may have
    // re-initialized the static palette while this one was paused.
    private boolean builtDark;
    private int builtAccent;
    private String builtLanguage;
    // Summary (root Settings) controls whose values can change in a
    // section page underneath; refreshed on resume without firing
    // their listeners (setChecked never does).
    private ModernSwitch summaryRootSwitch, summaryIdentitySwitch, summaryBlurSwitch;
    private TextView summaryThemeValue, summaryAccentValue, summaryLanguageValue,
        summaryHiddenValue, summaryAboutValue;
    @Override protected void onResume(){
        super.onResume();
        ThemeHelper.init(this);
        if (ThemeHelper.dark!=builtDark || ThemeHelper.accent!=builtAccent
                || (builtLanguage!=null && !builtLanguage.equals(LocaleHelper.choice(this)))) {
            recreate(); return;
        }
        updateSummaryValues();
    }
    private void updateSummaryValues(){
        SharedPreferences cfg=getSharedPreferences("cfg",MODE_PRIVATE);
        if (summaryRootSwitch!=null)
            summaryRootSwitch.setChecked(cfg.getBoolean("root_enabled",false));
        if (summaryIdentitySwitch!=null)
            summaryIdentitySwitch.setChecked(cfg.getBoolean("allow_agent_identity",false));
        if (summaryBlurSwitch!=null)
            summaryBlurSwitch.setChecked(ThemeHelper.blurEnabled(this));
        updateSummaryRow(summaryThemeValue,getString(R.string.theme),themeLabel());
        updateSummaryRow(summaryAccentValue,getString(R.string.accent_color),accentLabel());
        updateSummaryRow(summaryLanguageValue,getString(R.string.section_language),languageLabel());
        updateSummaryRow(summaryHiddenValue,getString(R.string.section_hidden_clients),
            hiddenClientsSubtitle());
        updateSummaryRow(summaryAboutValue,getString(R.string.app_name),versionSubtitle());
    }
    private ScrollView settingsScroll;
    // Programmatic switch reverts must not re-enter the listeners:
    // without these guards a failed commit reverting the identity
    // switch to off would itself run an identity reset, and
    // reverting the root switch would close/reopen the root shell.
    private boolean identitySwitchGuard;
    private boolean rootSwitchGuard;
    private EditText agentNameInput;
    private EditText hexInput;
    @Override protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(LocaleHelper.wrap(base));
    }
    private int dp(float v){ return Math.round(v*getResources().getDisplayMetrics().density); }
    private void updateSummaryRow(TextView subtitle,String title,String value){
        if (subtitle==null) return;
        subtitle.setText(value);
        // Keep the row's spoken label in sync with its new value.
        if (subtitle.getParent() instanceof View
                && ((View)subtitle.getParent()).getParent() instanceof View)
            ((View)((View)subtitle.getParent()).getParent())
                .setContentDescription(title+", "+value);
    }
    // Settings design: uppercase gray section headings above white /
    // surface cards (28dp radius) on the gray gradient, rows with a
    // title and subtitle, inset dividers and chevrons. The light
    // gradient matches the reference screenshot; the dark one is its
    // charcoal equivalent so surface cards still separate from it.
    private android.graphics.drawable.GradientDrawable settingsGradient(){
        android.graphics.drawable.GradientDrawable d=new android.graphics.drawable.GradientDrawable(
            android.graphics.drawable.GradientDrawable.Orientation.TOP_BOTTOM,
            ThemeHelper.dark
                ? new int[]{0xFF2B2E34,0xFF2B2E34,0xFF1A1C20,0xFF0B0B0D,0xFF050506}
                : new int[]{0xFFCED3DA,0xFFCED3DA,0xFFDEE2E8,0xFFF2F2F7,0xFFF2F2F7});
        if (Build.VERSION.SDK_INT>=29)
            d.setColors(ThemeHelper.dark
                    ? new int[]{0xFF2B2E34,0xFF2B2E34,0xFF1A1C20,0xFF0B0B0D,0xFF050506}
                    : new int[]{0xFFCED3DA,0xFFCED3DA,0xFFDEE2E8,0xFFF2F2F7,0xFFF2F2F7},
                new float[]{0f,0.035f,0.16f,0.30f,1f});
        return d;
    }
    private TextView section(String t){
        TextView tv=new TextView(this); tv.setText(t); tv.setTextColor(ThemeHelper.secondary);
        tv.setTextSize(13); tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setLetterSpacing(0.05f);
        tv.setPaddingRelative(dp(6),dp(28),dp(6),dp(10)); return tv;
    }
    private TextView sectionUpper(String t){
        return section(t.toUpperCase(java.util.Locale.getDefault()));
    }
    private TextView label(String t){
        TextView tv=new TextView(this); tv.setText(t); tv.setTextColor(ThemeHelper.text);
        tv.setTextSize(17); tv.setPadding(0,dp(2),0,dp(4)); return tv;
    }
    private TextView hint(String t){
        TextView tv=new TextView(this); tv.setText(t); tv.setTextColor(ThemeHelper.secondary);
        tv.setTextSize(14); tv.setLineSpacing(0,1.15f); return tv;
    }
    private LinearLayout card(){
        LinearLayout card=new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(cardBg(ThemeHelper.surface,28));
        // Clip row ripples and focus fills to the card corners.
        card.setClipToOutline(true);
        card.setOutlineProvider(android.view.ViewOutlineProvider.BACKGROUND);
        return card;
    }
    private LinearLayout contentBlock(){
        LinearLayout block=new LinearLayout(this);
        block.setOrientation(LinearLayout.VERTICAL);
        block.setPadding(dp(20),dp(16),dp(20),dp(16));
        return block;
    }
    private View divider(){
        View v=new View(this);
        v.setBackgroundColor(ThemeHelper.cardStroke);
        v.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(
            -1,Math.max(1,Math.round(getResources().getDisplayMetrics().density*0.75f)));
        lp.setMarginStart(dp(20)); lp.setMarginEnd(dp(20));
        v.setLayoutParams(lp);
        return v;
    }
    private TextView rowTitle(String t){
        TextView tv=new TextView(this); tv.setText(t); tv.setTextColor(ThemeHelper.text);
        tv.setTextSize(17); tv.setLineSpacing(0,1.1f); return tv;
    }
    private TextView rowSubtitle(String t){
        TextView tv=new TextView(this); tv.setText(t); tv.setTextColor(ThemeHelper.secondary);
        tv.setTextSize(14); tv.setLineSpacing(0,1.15f);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);
        lp.topMargin=dp(3); tv.setLayoutParams(lp);
        return tv;
    }
    private LinearLayout textColumn(String title,String subtitle,TextView[] subtitleOut){
        LinearLayout col=new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.addView(rowTitle(title));
        if (subtitle!=null && !subtitle.isEmpty()) {
            TextView sub=rowSubtitle(subtitle);
            col.addView(sub);
            if (subtitleOut!=null) subtitleOut[0]=sub;
        }
        return col;
    }
    private android.graphics.drawable.RippleDrawable rowRipple(){
        return new android.graphics.drawable.RippleDrawable(
            android.content.res.ColorStateList.valueOf(ThemeHelper.pillBg),null,
            shape(ThemeHelper.surface,0,0,0));
    }
    private LinearLayout navRow(String title,String subtitle,TextView[] subtitleOut,
            View.OnClickListener click){
        LinearLayout row=new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(72));
        row.setPaddingRelative(dp(20),dp(14),dp(14),dp(14));
        row.setFocusable(true); row.setClickable(true);
        row.setContentDescription(subtitle==null||subtitle.isEmpty()
            ? title : title+", "+subtitle);
        row.setBackground(rowRipple());
        row.setOnFocusChangeListener((v,focused)->row.setBackground(focused
            ? shape(ThemeHelper.pillBg,20,ThemeHelper.accent,2) : rowRipple()));
        row.setOnClickListener(click);
        row.addView(textColumn(title,subtitle,subtitleOut),
            new LinearLayout.LayoutParams(0,-2,1));
        TextView chevron=new TextView(this);
        boolean rtl=getResources().getConfiguration().getLayoutDirection()
            == View.LAYOUT_DIRECTION_RTL;
        chevron.setText(rtl?"\u2039":"\u203a");
        chevron.setTextColor(ThemeHelper.muted); chevron.setTextSize(26);
        chevron.setIncludeFontPadding(false); chevron.setGravity(Gravity.CENTER);
        chevron.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams clp=new LinearLayout.LayoutParams(dp(24),-2);
        clp.setMarginStart(dp(8)); row.addView(chevron,clp);
        return row;
    }
    private LinearLayout switchRow(String title,String subtitle,ModernSwitch sw,
            boolean wideSubtitle){
        LinearLayout row=new LinearLayout(this);
        row.setMinimumHeight(dp(72));
        row.setPaddingRelative(dp(20),dp(12),dp(16),dp(14));
        row.setClickable(true);
        row.setBackground(rowRipple());
        // Tapping anywhere on the row toggles, as the previous
        // full-width switch row did; the switch itself stays the
        // focusable, accessible control.
        row.setOnClickListener(v->{ if (sw.isEnabled()) sw.performClick(); });
        LinearLayout.LayoutParams swLp=new LinearLayout.LayoutParams(dp(56),dp(48));
        if (wideSubtitle) {
            row.setOrientation(LinearLayout.VERTICAL);
            LinearLayout head=new LinearLayout(this);
            head.setOrientation(LinearLayout.HORIZONTAL);
            head.setGravity(Gravity.CENTER_VERTICAL);
            head.addView(rowTitle(title),new LinearLayout.LayoutParams(0,-2,1));
            swLp.setMarginStart(dp(12)); head.addView(sw,swLp);
            row.addView(head);
            if (subtitle!=null && !subtitle.isEmpty()) row.addView(rowSubtitle(subtitle));
        } else {
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.addView(textColumn(title,subtitle,null),
                new LinearLayout.LayoutParams(0,-2,1));
            swLp.setMarginStart(dp(12)); row.addView(sw,swLp);
        }
        return row;
    }
    private void styleSettingsInput(EditText input){
        ThemeHelper.styleTextInput(input);
        input.setBackground(shape(ThemeHelper.dark?0xFF1C1C1E:0xFFF2F2F7,16,
            ThemeHelper.cardStroke,1));
        input.setPadding(dp(16),dp(12),dp(16),dp(12));
        input.setMinHeight(dp(52));
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);
        lp.topMargin=dp(10); lp.bottomMargin=dp(4);
        input.setLayoutParams(lp);
    }
    private void openSection(String key){
        Intent i=new Intent(this,SettingsActivity.class);
        i.putExtra("section",key); startActivity(i);
    }
    private String themeLabel(){
        String choice=ThemeHelper.choice(this);
        return getString(ThemeHelper.LIGHT.equals(choice) ? R.string.theme_light
            : ThemeHelper.DARK.equals(choice) ? R.string.theme_dark : R.string.theme_auto);
    }
    private String accentLabel(){
        switch (ThemeHelper.effectiveAccent(this)) {
            case "white": return getString(R.string.color_white);
            case "black": return getString(R.string.color_black);
            case "red": return getString(R.string.color_red);
            case "orange": return getString(R.string.color_orange);
            case "yellow": return getString(R.string.color_yellow);
            case "blue": return getString(R.string.color_blue);
            case "purple": return getString(R.string.color_purple);
            case "pink": return getString(R.string.color_pink);
            case "cyan": return getString(R.string.color_cyan);
            case "gray": return getString(R.string.color_gray);
            case "brown": return getString(R.string.color_brown);
            case "lime": return getString(R.string.color_lime);
            case "indigo": return getString(R.string.color_indigo);
            case "custom": return getString(R.string.color_custom);
            default: return getString(R.string.color_green);
        }
    }
    private String[][] languageOptions(){
        return new String[][]{{LocaleHelper.AUTO,getString(R.string.language_auto)},
            {"en","English"},{"es","Espa\u00f1ol"},{"zh","\u4e2d\u6587\u7b80\u4f53"},
            {"pt","Portugu\u00eas"},{"fr","Fran\u00e7ais"},{"de","Deutsch"},
            {"it","Italiano"},{"ja","\u65e5\u672c\u8a9e"},{"ko","\ud55c\uad6d\uc5b4"},
            {"ru","\u0420\u0443\u0441\u0441\u043a\u0438\u0439"},
            {"hi","\u0939\u093f\u0928\u094d\u0926\u0940"},
            {"ar","\u0627\u0644\u0639\u0631\u0628\u064a\u0629"},
            {"in","Bahasa Indonesia"}};
    }
    private String languageLabel(){
        String choice=LocaleHelper.choice(this);
        for (String[] lang:languageOptions()) if (lang[0].equals(choice)) return lang[1];
        return getString(R.string.language_auto);
    }
    private String versionSubtitle(){
        String ver=""; int code=0;
        try {
            android.content.pm.PackageInfo pi=
                getPackageManager().getPackageInfo(getPackageName(),0);
            ver=pi.versionName; code=pi.versionCode;
        } catch (Exception ignored) {}
        return getString(R.string.about_version)+" "+ver+" ("+code+")";
    }
    private String hiddenClientsSubtitle(){
        java.util.Set<String> hidden=new java.util.TreeSet<>(
            getSharedPreferences("cfg",MODE_PRIVATE)
                .getStringSet("hidden_clients",new java.util.HashSet<>()));
        if (hidden.isEmpty()) return getString(R.string.no_hidden_clients);
        return String.join(", ",hidden);
    }
    private android.graphics.drawable.GradientDrawable cardBg(int color, int radius){
        android.graphics.drawable.GradientDrawable bg=new android.graphics.drawable.GradientDrawable();
        bg.setShape(android.graphics.drawable.GradientDrawable.RECTANGLE);
        bg.setCornerRadius(dp(radius)); bg.setColor(color);
        bg.setStroke(dp(1),ThemeHelper.cardStroke); return bg;
    }
    private LinearLayout infoRow(String label, String value){
        LinearLayout row=new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(20),dp(15),dp(20),dp(15));
        TextView l=new TextView(this); l.setText(label); l.setTextColor(ThemeHelper.secondary);
        l.setTextSize(15); l.setSingleLine(true); l.setEllipsize(android.text.TextUtils.TruncateAt.END);
        TextView v=new TextView(this); v.setText(value); v.setTextColor(ThemeHelper.text);
        v.setTextSize(15); v.setGravity(Gravity.END); v.setSingleLine(true);
        v.setEllipsize(android.text.TextUtils.TruncateAt.END);
        row.addView(l,new LinearLayout.LayoutParams(0,-2,1));
        LinearLayout.LayoutParams vlp=new LinearLayout.LayoutParams(0,-2,1);
        vlp.setMarginStart(dp(16)); row.addView(v,vlp);
        return row;
    }

    private android.graphics.drawable.GradientDrawable shape(int color, float radius, int strokeColor, int strokeDp){
        android.graphics.drawable.GradientDrawable d=new android.graphics.drawable.GradientDrawable();
        d.setShape(android.graphics.drawable.GradientDrawable.RECTANGLE);
        d.setCornerRadius(dp(radius)); d.setColor(color);
        if (strokeDp>0) d.setStroke(dp(strokeDp),strokeColor);
        return d;
    }
    private android.graphics.drawable.GradientDrawable oval(int color, int strokeColor, int strokeDp, int sizeDp){
        android.graphics.drawable.GradientDrawable d=new android.graphics.drawable.GradientDrawable();
        d.setShape(android.graphics.drawable.GradientDrawable.OVAL);
        d.setColor(color);
        if (strokeDp>0) d.setStroke(dp(strokeDp),strokeColor);
        d.setSize(dp(sizeDp),dp(sizeDp));
        return d;
    }
    private void styleButton(Button b, boolean fullWidth){
        android.graphics.drawable.StateListDrawable states=new android.graphics.drawable.StateListDrawable();
        states.addState(new int[]{-android.R.attr.state_enabled},shape(ThemeHelper.buttonDisabled,999,ThemeHelper.cardStroke,1));
        states.addState(new int[]{android.R.attr.state_pressed},shape(ThemeHelper.buttonPressed,999,ThemeHelper.accent,1));
        states.addState(new int[]{android.R.attr.state_focused},shape(ThemeHelper.buttonFocused,999,ThemeHelper.accent,1));
        states.addState(new int[]{},shape(ThemeHelper.buttonNormal,999,ThemeHelper.accent,1));
        b.setBackground(new android.graphics.drawable.RippleDrawable(
            android.content.res.ColorStateList.valueOf(ThemeHelper.pillBg),states,shape(ThemeHelper.surface,999,0,0)));
        b.setTextColor(new android.content.res.ColorStateList(
            new int[][]{{-android.R.attr.state_enabled},{}},
            new int[]{ThemeHelper.muted,ThemeHelper.buttonText}));
        b.setTextSize(15); b.setTypeface(Typeface.DEFAULT_BOLD); b.setAllCaps(false);
        b.setMinHeight(dp(48)); b.setMinimumHeight(dp(48));
        b.setPadding(dp(20),dp(12),dp(20),dp(12));
        b.setStateListAnimator(null); b.setElevation(0);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(fullWidth?-1:-2,-2);
        lp.topMargin=dp(8); lp.bottomMargin=dp(8);
        if (!fullWidth) lp.setMarginStart(dp(12));
        b.setLayoutParams(lp);
    }
// Custom switch: the platform Switch positions its thumb from intrinsic
    // drawable bounds, which repeatedly displaced the circle. Here the track
    // and thumb are drawn from one exact rectangle, so their geometry cannot
    // drift apart: 52x30dp track, uniform 26/7dp inset
    // on all sides (13 native pixels at the reference 3.5 density, proportional to the smaller track),
    // snapped to whole pixels so the on/off margins are
    // identical in pixels, not only in dp. The centers keep the same
    // travel as before (inset+radius is unchanged); only the circle
    // diameter changes with the requested margin. An enabled track has no stroke ring: the
    // old off-only visible ring (gray, inside the track edge) ate 1dp of
    // the visual margin while the on ring was accent-colored and merged
    // with the track fill, so the on margin looked 1dp larger despite
    // symmetric centers. Only a disabled track keeps its outline, in both
    // checked states alike.
    private class ModernSwitch extends View implements android.widget.Checkable {
        interface OnCheckedChangeListener { void onCheckedChanged(ModernSwitch button, boolean checked); }
        private final Paint paint=new Paint(Paint.ANTI_ALIAS_FLAG);
        private final android.text.TextPaint textPaint=new android.text.TextPaint(Paint.ANTI_ALIAS_FLAG);
        private CharSequence text="";
        private boolean checked;
        // In a title/subtitle row the texts live beside the switch;
        // the switch then measures and draws only its 52x30dp track
        // (plus the 4dp reserve) and keeps the label for accessibility.
        private boolean drawLabel=true;
        private float position; // 0 = off, 1 = on
        private android.animation.ValueAnimator animator;
        private OnCheckedChangeListener listener;

        ModernSwitch(android.content.Context context){
            super(context);
            setFocusable(true);
            setClickable(true);
            setMinimumHeight(dp(48));
            textPaint.setTextSize(16f*getResources().getDisplayMetrics().scaledDensity);
        }
        void setText(CharSequence value){
            text=value==null?"":value;
            setContentDescription(text);
            requestLayout(); invalidate();
        }
        void setDrawLabel(boolean value){ drawLabel=value; requestLayout(); invalidate(); }
        void setTextColor(int color){ textPaint.setColor(color); invalidate(); }
        void setTextSize(float sp){
            textPaint.setTextSize(sp*getResources().getDisplayMetrics().scaledDensity);
            requestLayout(); invalidate();
        }
        void setOnCheckedChangeListener(OnCheckedChangeListener value){ listener=value; }
        @Override public boolean isChecked(){ return checked; }
        @Override public void setChecked(boolean value){
            if(checked==value && position==(value?1f:0f)) return;
            checked=value;
            refreshDrawableState();
            float target=value?1f:0f;
            if(!isShown()){
                if(animator!=null) animator.cancel();
                position=target; invalidate(); return;
            }
            if(animator!=null) animator.cancel();
            animator=android.animation.ValueAnimator.ofFloat(position,target);
            animator.setDuration(180);
            animator.setInterpolator(new android.view.animation.DecelerateInterpolator());
            animator.addUpdateListener(a->{ position=(Float)a.getAnimatedValue(); invalidate(); });
            animator.start();
        }
        @Override public void toggle(){ setChecked(!checked); }
        @Override public boolean performClick(){
            if(!isEnabled()) return false;
            toggle();
            boolean handled=super.performClick();
            if(listener!=null) listener.onCheckedChanged(this,checked);
            sendAccessibilityEvent(android.view.accessibility.AccessibilityEvent.TYPE_VIEW_CLICKED);
            return true;
        }
        @Override public boolean onKeyDown(int keyCode, android.view.KeyEvent event){
            if(isEnabled() && (keyCode==android.view.KeyEvent.KEYCODE_SPACE ||
                    keyCode==android.view.KeyEvent.KEYCODE_ENTER ||
                    keyCode==android.view.KeyEvent.KEYCODE_DPAD_CENTER)){
                if(event.getRepeatCount()==0) performClick();
                return true;
            }
            return super.onKeyDown(keyCode,event);
        }
        @Override protected int[] onCreateDrawableState(int extraSpace){
            int[] state=super.onCreateDrawableState(extraSpace+1);
            if(checked) mergeDrawableStates(state,new int[]{android.R.attr.state_checked});
            return state;
        }
        @Override public void onInitializeAccessibilityNodeInfo(android.view.accessibility.AccessibilityNodeInfo info){
            super.onInitializeAccessibilityNodeInfo(info);
            info.setClassName("android.widget.Switch");
            info.setCheckable(true);
            info.setChecked(checked);
            info.setClickable(isEnabled());
            info.setText(text);
        }
        @Override protected void onMeasure(int widthMeasureSpec,int heightMeasureSpec){
            float textWidth=textPaint.measureText(text.toString());
            int switchWidth=dp(52)+dp(4);
            int desiredWidth=drawLabel
                ? (int)Math.ceil(textWidth)+dp(16)+switchWidth : switchWidth;
            int desiredHeight=Math.max(dp(48),(int)Math.ceil(textPaint.getFontMetrics().bottom-textPaint.getFontMetrics().top)+dp(12));
            int width=resolveSize(Math.max(desiredWidth,switchWidth),widthMeasureSpec);
            // In a vertical settings list, take the offered width so the
            // switch sits at the end, exactly like the previous row.
            if(drawLabel && MeasureSpec.getMode(widthMeasureSpec)==MeasureSpec.AT_MOST)
                width=MeasureSpec.getSize(widthMeasureSpec);
            setMeasuredDimension(width,resolveSize(desiredHeight,heightMeasureSpec));
        }
        @Override protected void onDraw(Canvas canvas){
            super.onDraw(canvas);
            boolean rtl=getLayoutDirection()==LAYOUT_DIRECTION_RTL;
            float density=getResources().getDisplayMetrics().density;
            // Snap the capsule to whole pixels and derive the thumb
            // from the snapped inset, so thumb edges land on whole
            // pixels at both ends and the anti-aliased margins match
            // exactly on and off at any density.
            int trackW=Math.round(52*density), trackH=Math.round(30*density);
            int inset=Math.round((26f/7f)*density);
            float radius=(trackH-2*inset)/2f;
            int reserve=Math.round(4*density);
            int trackLeft=rtl?reserve:getWidth()-reserve-trackW;
            int trackRight=trackLeft+trackW;
            int trackTop=Math.round((getHeight()-trackH)/2f);
            float centerY=trackTop+trackH/2f;

            if (drawLabel) {
                // Label on the start side, ellipsized before the switch.
                float available=getWidth()-trackW-reserve-dp(16);
                CharSequence shown=android.text.TextUtils.ellipsize(text,textPaint,Math.max(0,available),
                    android.text.TextUtils.TruncateAt.END);
                Paint.FontMetrics fm=textPaint.getFontMetrics();
                float baseline=centerY-(fm.ascent+fm.descent)/2f;
                textPaint.setTextAlign(rtl?Paint.Align.RIGHT:Paint.Align.LEFT);
                canvas.drawText(shown.toString(),rtl?getWidth():0,baseline,textPaint);
            }

            // Track. No stroke ring while enabled (see class comment):
            // a ring visible only in one state changes the visual
            // circle-to-capsule margin in that state alone.
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(!isEnabled()?ThemeHelper.switchTrackDisabled:
                checked?ThemeHelper.accent:ThemeHelper.switchTrackOff);
            RectF track=new RectF(trackLeft,trackTop,trackRight,trackTop+trackH);
            canvas.drawRoundRect(track,trackH/2f,trackH/2f,paint);
            if(!isEnabled()){
                paint.setStyle(Paint.Style.STROKE);
                paint.setStrokeWidth(dp(1));
                paint.setColor(ThemeHelper.switchStrokeDisabled);
                float half=dp(1)/2f;
                canvas.drawRoundRect(new RectF(trackLeft+half,trackTop+half,trackRight-half,trackTop+trackH-half),
                    (trackH-dp(1))/2f,(trackH-dp(1))/2f,paint);
            }

            // Thumb center travels only between the two exact inset centers.
            float offCenter=rtl?trackRight-inset-radius:trackLeft+inset+radius;
            float onCenter=rtl?trackLeft+inset+radius:trackRight-inset-radius;
            float centerX=offCenter+(onCenter-offCenter)*position;
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(!isEnabled()?ThemeHelper.muted:
                checked?ThemeHelper.switchThumbOn:ThemeHelper.switchThumbOff);
            canvas.drawCircle(centerX,centerY,radius,paint);
            if(isPressed() && isEnabled()){
                paint.setStyle(Paint.Style.STROKE);
                paint.setStrokeWidth(dp(1));
                paint.setColor(ThemeHelper.accent);
                canvas.drawCircle(centerX,centerY,radius-dp(1)/2f,paint);
            }
            if(isFocused() && isEnabled()){
                paint.setStyle(Paint.Style.STROKE);
                paint.setStrokeWidth(dp(2));
                paint.setColor(ThemeHelper.accent);
                canvas.drawRoundRect(new RectF(trackLeft-dp(3),trackTop-dp(3),trackRight+dp(3),trackTop+trackH+dp(3)),
                    trackH/2f+dp(3),trackH/2f+dp(3),paint);
            }
        }
        @Override protected void onDetachedFromWindow(){
            if(animator!=null) animator.cancel();
            super.onDetachedFromWindow();
        }
    }
    private void styleSwitch(ModernSwitch sw){
        sw.setMinimumHeight(dp(48));
        sw.setBackground(new android.graphics.drawable.RippleDrawable(
            android.content.res.ColorStateList.valueOf(ThemeHelper.pillBg),null,shape(ThemeHelper.surface,16,0,0)));
    }
    private ModernSwitch makeSwitch(String title,boolean checked){
        ModernSwitch sw=new ModernSwitch(this);
        sw.setText(title);
        sw.setTextColor(ThemeHelper.text); sw.setTextSize(17); styleSwitch(sw);
        sw.setDrawLabel(false);
        sw.setChecked(checked);
        return sw;
    }
    // One binding per opt-in, shared by the summary row and the
    // section page so both switches behave identically.
    private void bindIdentitySwitch(ModernSwitch sw){
        SharedPreferences cfg=getSharedPreferences("cfg",MODE_PRIVATE);
        sw.setOnCheckedChangeListener((b,checked)->{
            if (identitySwitchGuard) return;
            // A previously failed reset left identity data behind,
            // tombstoned. Reactivation must retry the reset off the
            // UI thread and only then commit the opt-in, so the old
            // identity can never resurrect by toggling back on.
            if (checked && Store.get(this).identityResetFailed()) {
                b.setEnabled(false);
                final String failMsg=getString(R.string.operation_failed);
                new Thread(() -> {
                    boolean ok=Store.get(this).resetIdentity()
                        && cfg.edit().putBoolean("allow_agent_identity",true).commit()
                        && Store.get(this).requestIdentity();
                    runOnUiThread(() -> {
                        b.setEnabled(true);
                        if (!ok) {
                            identitySwitchGuard=true;
                            b.setChecked(false);
                            identitySwitchGuard=false;
                            Toast.makeText(getApplicationContext(),failMsg,
                                Toast.LENGTH_SHORT).show();
                        }
                    });
                }).start();
                return;
            }
            // Security/privacy opt-in: commit, and revert the switch
            // when persistence fails so UI never claims a state that
            // a process death would undo.
            if (!cfg.edit().putBoolean("allow_agent_identity",checked).commit()) {
                identitySwitchGuard=true;
                b.setChecked(!checked);
                identitySwitchGuard=false;
                Toast.makeText(this,getString(R.string.operation_failed),Toast.LENGTH_SHORT).show();
                return;
            }
            if (checked) {
                // Ask the agent (via identityRequested in protocol
                // responses) to configure/send its identity.
                Store.get(this).requestIdentity();
            }
            if (!checked) {
                // File renames/deletes + fsync: off the UI thread.
                b.setEnabled(false);
                final String failMsg=getString(R.string.operation_failed);
                new Thread(() -> {
                    boolean ok=Store.get(this).resetIdentity();
                    runOnUiThread(() -> {
                        b.setEnabled(true);
                        if (!ok) Toast.makeText(getApplicationContext(),failMsg,
                            Toast.LENGTH_SHORT).show();
                    });
                }).start();
            }
        });
    }
    private void bindRootSwitch(ModernSwitch sw){
        SharedPreferences cfg=getSharedPreferences("cfg",MODE_PRIVATE);
        sw.setOnCheckedChangeListener((b,checked)->{
            if (rootSwitchGuard) return;
            if (!checked) {
                if (!cfg.edit().putBoolean("root_enabled",false).commit()) {
                    rootSwitchGuard=true;
                    b.setChecked(true);
                    rootSwitchGuard=false;
                    Toast.makeText(this,getString(R.string.operation_failed),Toast.LENGTH_SHORT).show();
                    return;
                }
                // Turning it off closes the root shell synchronously
                // (close() never waits for a command), so no queued
                // exec can start a fresh su after opt-out and a quick
                // toggle back on cannot be undone by a delayed close.
                RootShell.get().close();
                return;
            }
            // Turning it on first proves root is actually granted
            // to this app: probe "id -u" through the root shell
            // (longer deadline so the owner can answer the root
            // manager's prompt) and only persist root_enabled when
            // the shell really is uid 0. If the grant is denied,
            // missing or times out, the switch reverts to off, the
            // preference stays off, the shell gate closes again
            // and an error is shown; root features never arm on an
            // unverified grant.
            b.setEnabled(false);
            RootShell.get().reopen();
            final String deniedMsg=getString(R.string.root_not_granted);
            final String failMsg=getString(R.string.operation_failed);
            new Thread(() -> {
                boolean granted=false;
                try {
                    String out=RootShell.get().exec("id -u",30000);
                    granted="0".equals(out.trim());
                } catch (Exception ignored) {}
                boolean saved=granted
                    && cfg.edit().putBoolean("root_enabled",true).commit();
                if (!saved) RootShell.get().close();
                final boolean okGranted=granted;
                final boolean okSaved=saved;
                runOnUiThread(() -> {
                    // Destroyed while the probe waited: the grant
                    // result was already persisted (or the shell
                    // closed) above; do not touch the dead switch
                    // or toast from a destroyed activity.
                    if (isDestroyed()) return;
                    b.setEnabled(true);
                    if (okSaved) return;
                    rootSwitchGuard=true;
                    b.setChecked(false);
                    rootSwitchGuard=false;
                    Toast.makeText(getApplicationContext(),
                        okGranted?failMsg:deniedMsg,Toast.LENGTH_LONG).show();
                });
            }).start();
        });
    }
    private void bindBlurSwitch(ModernSwitch sw){
        sw.setOnCheckedChangeListener((b,checked)->{
            if (!ThemeHelper.saveBlurEnabled(this,checked)) {
                b.setChecked(!checked);
                Toast.makeText(this,getString(R.string.operation_failed),Toast.LENGTH_SHORT).show();
            }
        });
    }
    /** SeekBar thumb that is a perfect circle at every moment: one
     *  fixed intrinsic size in every state (the old pressed/focused
     *  thumbs were larger than the default, so the circle grew and
     *  could stretch while moving), drawn with diameter
     *  min(bounds width, bounds height) centered in its bounds, so
     *  even a non-square bounds rectangle cannot elongate it. No
     *  elastic stretch is ever applied to the slider. */
    private class CircleThumbDrawable extends android.graphics.drawable.Drawable {
        private final Paint paint=new Paint(Paint.ANTI_ALIAS_FLAG);
        private final int fill, stroke, strokeWidthPx, sizePx;
        CircleThumbDrawable(int fill,int stroke,int strokeDp){
            this.fill=fill; this.stroke=stroke;
            float density=getResources().getDisplayMetrics().density;
            this.strokeWidthPx=Math.max(0,Math.round(strokeDp*density));
            this.sizePx=Math.round(24*density);
        }
        @Override public void draw(Canvas canvas){
            Rect b=getBounds();
            float diameter=Math.min(b.width(),b.height());
            float cx=b.exactCenterX(), cy=b.exactCenterY();
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(fill);
            canvas.drawCircle(cx,cy,diameter/2f,paint);
            if(strokeWidthPx>0){
                paint.setStyle(Paint.Style.STROKE);
                paint.setStrokeWidth(strokeWidthPx);
                paint.setColor(stroke);
                canvas.drawCircle(cx,cy,diameter/2f-strokeWidthPx/2f,paint);
            }
        }
        @Override public int getIntrinsicWidth(){ return sizePx; }
        @Override public int getIntrinsicHeight(){ return sizePx; }
        @Override public void setAlpha(int alpha){ paint.setAlpha(alpha); }
        @Override public void setColorFilter(ColorFilter filter){
            paint.setColorFilter(filter);
        }
        @Override public int getOpacity(){
            return android.graphics.PixelFormat.TRANSLUCENT;
        }
    }
    private void styleSeekBar(SeekBar bar){
        android.graphics.drawable.GradientDrawable bg=shape(ThemeHelper.seekTrack,999,0,0);
        bg.setSize(-1,dp(6));
        android.graphics.drawable.GradientDrawable progress=shape(ThemeHelper.accent,999,0,0);
        progress.setSize(-1,dp(6));
        android.graphics.drawable.ClipDrawable clipped=new android.graphics.drawable.ClipDrawable(
            progress,Gravity.START,android.graphics.drawable.ClipDrawable.HORIZONTAL);
        android.graphics.drawable.LayerDrawable layers=new android.graphics.drawable.LayerDrawable(
            new android.graphics.drawable.Drawable[]{bg,clipped});
        layers.setId(0,android.R.id.background);
        layers.setId(1,android.R.id.progress);
        bar.setProgressDrawable(layers); bar.setSplitTrack(false);
        // Same 24dp circle in every state; only colors change while
        // moving, never the diameter or shape.
        android.graphics.drawable.StateListDrawable thumb=new android.graphics.drawable.StateListDrawable();
        thumb.addState(new int[]{-android.R.attr.state_enabled},
            new CircleThumbDrawable(ThemeHelper.muted,ThemeHelper.muted,0));
        thumb.addState(new int[]{android.R.attr.state_pressed},
            new CircleThumbDrawable(ThemeHelper.accent,ThemeHelper.surface,2));
        thumb.addState(new int[]{android.R.attr.state_focused},
            new CircleThumbDrawable(ThemeHelper.surface,ThemeHelper.accent,3));
        thumb.addState(new int[]{},
            new CircleThumbDrawable(ThemeHelper.surface,ThemeHelper.accent,2));
        bar.setThumb(thumb);
        bar.setThumbTintList(null);
        bar.setThumbOffset(Math.round(12*getResources().getDisplayMetrics().density));
        bar.setStateListAnimator(null);
        bar.setMinHeight(dp(48)); bar.setPadding(dp(14),0,dp(14),0);
        // No ripple background: its horizontal spread around the
        // thumb read as the circle elongating while dragging.
        bar.setBackground(new android.graphics.drawable.ColorDrawable(
            android.graphics.Color.TRANSPARENT));
    }
    private android.graphics.drawable.Drawable radioIcon(boolean checked, boolean enabled){
        int ring=!enabled?ThemeHelper.muted:(checked?ThemeHelper.accent:ThemeHelper.secondary);
        android.graphics.drawable.GradientDrawable outer=oval(Color.TRANSPARENT,ring,2,20);
        android.graphics.drawable.GradientDrawable inner=oval(
            checked?(enabled?ThemeHelper.accent:ThemeHelper.muted):Color.TRANSPARENT,0,0,10);
        android.graphics.drawable.LayerDrawable layers=new android.graphics.drawable.LayerDrawable(
            new android.graphics.drawable.Drawable[]{outer,inner});
        layers.setLayerInset(1,dp(5),dp(5),dp(5),dp(5));
        return layers;
    }
    private void styleRadio(RadioButton rb){
        android.graphics.drawable.StateListDrawable icon=new android.graphics.drawable.StateListDrawable();
        icon.addState(new int[]{-android.R.attr.state_enabled,android.R.attr.state_checked},radioIcon(true,false));
        icon.addState(new int[]{-android.R.attr.state_enabled},radioIcon(false,false));
        icon.addState(new int[]{android.R.attr.state_focused,android.R.attr.state_checked},radioIcon(true,true));
        icon.addState(new int[]{android.R.attr.state_focused},radioIcon(false,true));
        icon.addState(new int[]{android.R.attr.state_checked},radioIcon(true,true));
        icon.addState(new int[]{},radioIcon(false,true));
        // Inset the circle itself: CompoundButton draws the button
        // drawable at the row edge regardless of padding, which
        // only moves the text. Symmetric insets keep RTL correct.
        rb.setButtonDrawable(new android.graphics.drawable.InsetDrawable(
            icon,dp(20),0,dp(20),0));
        rb.setMinHeight(dp(56)); rb.setGravity(Gravity.CENTER_VERTICAL);
        // Text sits after the inset button drawable plus the gap,
        // aligned with the accent rows (20dp inset + 24dp swatch).
        rb.setPaddingRelative(0,dp(10),dp(20),dp(10)); rb.setCompoundDrawablePadding(dp(12));
        rb.setBackground(new android.graphics.drawable.RippleDrawable(
            android.content.res.ColorStateList.valueOf(ThemeHelper.pillBg),null,shape(ThemeHelper.surface,0,0,0)));
    }

    private void addAccentSelector(LinearLayout root,String[] names,String[] customLabels){
        String[] keys=ThemeHelper.accentKeys();
        String current=ThemeHelper.effectiveAccent(this);
        // names are parallel to the full key order; map by key below.
        String[] all={"green","white","black","red","orange","yellow","blue","purple",
            "pink","cyan","gray","brown","lime","indigo"};
        boolean firstRow=true;
        for(String key:keys){
            if (!firstRow) root.addView(divider());
            firstRow=false;
            int idx=java.util.Arrays.asList(all).indexOf(key);
            final String name=names[idx];
            LinearLayout row=new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setMinimumHeight(dp(56));
            row.setPadding(dp(20),dp(10),dp(20),dp(10));
            row.setFocusable(true);
            boolean selected = key.equals(current);
            row.setSelected(selected);
            row.setContentDescription(selected
                ? getString(R.string.accent_selected, name) : name);
            if (Build.VERSION.SDK_INT >= 30)
                row.setStateDescription(selected ? getString(R.string.accent_selected, name) : name);
            row.setBackground(rowRipple());
            TextView swatch=new TextView(this);
            swatch.setText(key.equals(current)?"\u2713":"");
            swatch.setGravity(Gravity.CENTER);
            swatch.setTextSize(15); swatch.setTypeface(Typeface.DEFAULT_BOLD);
            int sw=ThemeHelper.accentSwatch(this,key);
            double lum=(0.2126*Color.red(sw)+0.7152*Color.green(sw)+0.0722*Color.blue(sw))/255.0;
            swatch.setTextColor(lum>0.55?0xFF111114:Color.WHITE);
            android.graphics.drawable.GradientDrawable circle=new android.graphics.drawable.GradientDrawable();
            circle.setShape(android.graphics.drawable.GradientDrawable.OVAL);
            circle.setColor(sw);
            circle.setStroke(dp(key.equals(current)?3:1),key.equals(current)?ThemeHelper.text:ThemeHelper.stroke);
            swatch.setBackground(circle);
            LinearLayout.LayoutParams slp=new LinearLayout.LayoutParams(dp(24),dp(24));
            slp.setMarginEnd(dp(12));
            row.addView(swatch,slp);
            TextView tv=new TextView(this);
            tv.setText(name); tv.setTextColor(ThemeHelper.text); tv.setTextSize(17);
            row.addView(tv,new LinearLayout.LayoutParams(0,-2,1));
            final String mode=key;
            row.setOnFocusChangeListener((v,focused)->row.setBackground(focused
                ? shape(ThemeHelper.pillBg,20,ThemeHelper.accent,2) : rowRipple()));
            row.setOnClickListener(v->{
                if (mode.equals(ThemeHelper.effectiveAccent(this))) return;
                ThemeHelper.saveAccent(this,mode);
                recreate();
            });
            root.addView(row);
        }
        root.addView(divider());
        addCustomAccentEditor(root,customLabels);
    }

    private void addCustomAccentEditor(LinearLayout root,String[] labels){
        LinearLayout block=contentBlock();
        root.addView(block);
        block.addView(label(labels[0]));
        final int storedCustom=ThemeHelper.customAccentRgb(this);
        final int[] rgb={ThemeHelper.effectiveAccent(this).equals("custom")
            ?storedCustom:ThemeHelper.accent};
        LinearLayout top=new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL); top.setGravity(Gravity.CENTER_VERTICAL);
        TextView preview=new TextView(this);
        preview.setGravity(Gravity.CENTER); preview.setTextSize(15);
        preview.setTypeface(Typeface.DEFAULT_BOLD);
        LinearLayout.LayoutParams plp=new LinearLayout.LayoutParams(dp(48),dp(48));
        plp.setMarginEnd(dp(12)); top.addView(preview,plp);
        EditText hex=new EditText(this); styleSettingsInput(hex);
        hexInput=hex;
        hex.setSingleLine(true); hex.setTextColor(ThemeHelper.text);
        hex.setHintTextColor(ThemeHelper.muted); hex.setHint("#RRGGBB");
        hex.setContentDescription(labels[1]);
        LinearLayout.LayoutParams hexLp=new LinearLayout.LayoutParams(0,-2,1);
        hexLp.topMargin=dp(10); hexLp.bottomMargin=dp(4);
        top.addView(hex,hexLp);
        block.addView(top);
        TextView error=hint(""); error.setTextColor(ThemeHelper.error);
        error.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        error.setVisibility(View.GONE); block.addView(error);
        Button use=new Button(this); use.setText(labels[2]); styleButton(use,true);
        // Preview shows the effective color that will actually be
        // used (white/black swap and contrast adjustment included),
        // never a raw HEX the theme would render differently. The
        // check mark means exactly this HEX is the saved custom
        // color; typing a different valid HEX removes it and enables
        // saving. A valid HEX is always saveable: the stored value
        // stays exact and only the effective rendering is adjusted,
        // which the hint below the field states when it happens.
        Runnable refresh=()->{
            String value=hex.getText().toString().trim();
            boolean valid=value.matches("#[0-9A-Fa-f]{6}");
            if (valid) rgb[0]=Color.parseColor(value);
            int typed=Color.rgb(Color.red(rgb[0]),Color.green(rgb[0]),Color.blue(rgb[0]));
            int color=ThemeHelper.effectiveCustomRgb(typed,ThemeHelper.dark);
            android.graphics.drawable.GradientDrawable circle=new android.graphics.drawable.GradientDrawable();
            circle.setShape(android.graphics.drawable.GradientDrawable.OVAL);
            circle.setColor(color);
            circle.setStroke(dp(1),ThemeHelper.stroke);
            preview.setBackground(circle);
            double lum=(0.2126*Color.red(color)+0.7152*Color.green(color)+0.0722*Color.blue(color))/255.0;
            preview.setTextColor(lum>0.55?0xFF111114:Color.WHITE);
            boolean saved=valid && ThemeHelper.effectiveAccent(this).equals("custom")
                && typed==storedCustom;
            preview.setText(saved?"\u2713":"");
            preview.setContentDescription(String.format(java.util.Locale.ROOT,
                "#%06X", color&0xFFFFFF));
            if (!valid) {
                error.setText(labels[3]); error.setTextColor(ThemeHelper.error);
                error.setVisibility(View.VISIBLE);
            } else if (color!=typed) {
                error.setText(labels[4]); error.setTextColor(ThemeHelper.secondary);
                error.setVisibility(View.VISIBLE);
            } else {
                error.setVisibility(View.GONE);
            }
            use.setEnabled(valid && !saved);
        };
        hex.setText(String.format(java.util.Locale.ROOT,"#%06X",rgb[0]&0xFFFFFF));
        hex.addTextChangedListener(new android.text.TextWatcher(){
            public void beforeTextChanged(CharSequence s,int start,int count,int after){}
            public void onTextChanged(CharSequence s,int start,int before,int count){}
            public void afterTextChanged(android.text.Editable s){ refresh.run(); }
        });
        refresh.run();
        use.setOnClickListener(v->{
            String value=hex.getText().toString().trim();
            if(!value.matches("#[0-9A-Fa-f]{6}")){ refresh.run(); return; }
            if (!ThemeHelper.saveCustomAccent(this,Color.parseColor(value))) {
                Toast.makeText(this,getString(R.string.operation_failed),
                    Toast.LENGTH_SHORT).show();
                return;
            }
            recreate();
        });
        block.addView(use);
    }
    private void styleDialog(AlertDialog dialog){
        if (dialog.getWindow()!=null) dialog.getWindow().setBackgroundDrawable(shape(ThemeHelper.surface,28,ThemeHelper.cardStroke,1));
        for (int which : new int[]{AlertDialog.BUTTON_POSITIVE,AlertDialog.BUTTON_NEGATIVE,AlertDialog.BUTTON_NEUTRAL}) {
            Button b=dialog.getButton(which);
            if (b==null) continue;
            b.setAllCaps(false); b.setMinHeight(dp(48));
            b.setTextColor(which==AlertDialog.BUTTON_POSITIVE?ThemeHelper.accent:ThemeHelper.output);
            b.setPadding(dp(16),dp(10),dp(16),dp(10));
            b.setBackground(new android.graphics.drawable.RippleDrawable(
                android.content.res.ColorStateList.valueOf(ThemeHelper.pillBg),null,shape(ThemeHelper.surface,999,0,0)));
        }
    }
    @Override protected void onCreate(Bundle saved){
        super.onCreate(saved);
        ThemeHelper.applyWindow(this);
        builtDark=ThemeHelper.dark; builtAccent=ThemeHelper.accent;
        builtLanguage=LocaleHelper.choice(this);
        SharedPreferences cfg=getSharedPreferences("cfg",MODE_PRIVATE);
        ScrollView scroll=new ScrollView(this);
        settingsScroll=scroll;
        scroll.setBackground(settingsGradient()); ThemeHelper.styleScrollable(scroll);
        LinearLayout root=new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(android.graphics.Color.TRANSPARENT);
        final int[] insetsY={0,0,0,0};
        root.setPadding(dp(16),dp(16),dp(16),dp(32));
        Runnable applyRootPadding=()->{
            int width=scroll.getWidth();
            int side=width>0 ? Math.max(dp(16),(width-dp(720))/2) : dp(16);
            root.setPadding(side+insetsY[2],dp(16)+insetsY[0],side+insetsY[3],dp(32)+insetsY[1]);
        };
        root.setOnApplyWindowInsetsListener((v,insets)->{
            insetsY[0]=insets.getSystemWindowInsetTop();
            insetsY[1]=insets.getSystemWindowInsetBottom();
            insetsY[2]=insets.getSystemWindowInsetLeft();
            insetsY[3]=insets.getSystemWindowInsetRight();
            applyRootPadding.run();
            return insets;
        });
        scroll.addOnLayoutChangeListener((v,l,top,r,b,ol,ot,orr,ob)->applyRootPadding.run());
        root.setClipChildren(false); root.setClipToPadding(false);
        scroll.setClipChildren(false); scroll.setClipToPadding(false);
        LinearLayout top=new LinearLayout(this);
        top.setClipChildren(false); top.setClipToPadding(false);
        top.setOrientation(LinearLayout.HORIZONTAL); top.setGravity(Gravity.CENTER_VERTICAL);
        // Vector chevron, not a text glyph: font metrics pushed the
        // old "\u2039" below the bubble centre. The drawable's own
        // bounds centre exactly in the 37dp bubble (autoMirrored
        // handles RTL), matching the private app's ImageView arrow.
        ImageView back=new ImageView(this); back.setImageResource(R.drawable.ic_back);
        back.setColorFilter(ThemeHelper.text); back.setScaleType(ImageView.ScaleType.FIT_CENTER);
        back.setPadding(dp(7),dp(7),dp(7),dp(7));
        back.setOnClickListener(v->finish());
        back.setContentDescription(getString(R.string.back));
        back.setFocusable(true);
        back.setOnFocusChangeListener((v,focused)->{
            android.graphics.drawable.GradientDrawable bb=
                new android.graphics.drawable.GradientDrawable();
            bb.setShape(android.graphics.drawable.GradientDrawable.OVAL);
            bb.setColor(ThemeHelper.surface);
            bb.setStroke(dp(focused?3:1),focused?ThemeHelper.accent:ThemeHelper.cardStroke);
            v.setBackground(bb);
        });
        final float[] backStart = new float[2];
        final boolean[] backDragged = {false};
        back.setOnTouchListener((v, ev) -> {
            switch (ev.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    backStart[0] = ev.getRawX(); backStart[1] = ev.getRawY();
                    backDragged[0] = false;
                    v.animate().scaleX(0.889f).scaleY(0.889f).setDuration(120).start();
                    return true;
                case MotionEvent.ACTION_MOVE: {
                    float dx = ev.getRawX() - backStart[0], dy = ev.getRawY() - backStart[1];
                    if (Math.abs(dx) > 5 || Math.abs(dy) > 5) backDragged[0] = true;
                    float max = dp(28);
                    float rx = (float) ((1 - 1 / (0.05 * Math.abs(dx) / max + 1)) * max) * Math.signum(dx);
                    float ry = (float) ((1 - 1 / (0.05 * Math.abs(dy) / max + 1)) * max) * Math.signum(dy);
                    v.setTranslationX(rx); v.setTranslationY(ry);
                    double dist = Math.hypot(rx, ry);
                    float stretch = 1f + 0.2f * (float) Math.min(1, dist / max);
                    float axis = (float) (Math.abs(dx) / (Math.abs(dx) + Math.abs(dy) + 0.001));

                    float sx = 0.889f * (1f + (stretch - 1f) * (2f * axis - 1f));

                    float sy = 0.889f * (1f + (stretch - 1f) * (1f - 2f * axis));

                    v.setScaleX(sx); v.setScaleY(sy);
                    return true;
                }
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    v.animate().translationX(0).translationY(0).scaleX(1f).scaleY(1f)
                        .setDuration(420)
                        .setInterpolator(new android.view.animation.OvershootInterpolator(1.6f)).start();
                    if (!backDragged[0] && ev.getActionMasked() == MotionEvent.ACTION_UP)
                        v.performClick();
                    return true;
                default:
                    return false;
            }
        });
        android.graphics.drawable.GradientDrawable backBubble =
            new android.graphics.drawable.GradientDrawable();
        backBubble.setShape(android.graphics.drawable.GradientDrawable.OVAL);
        backBubble.setColor(ThemeHelper.surface);
        backBubble.setStroke(dp(1), ThemeHelper.cardStroke);
        back.setBackground(backBubble);
        LinearLayout.LayoutParams backLp = new LinearLayout.LayoutParams(dp(37),dp(37));
        backLp.setMarginEnd(dp(14)); backLp.gravity=Gravity.CENTER_VERTICAL;
        top.addView(back,backLp);
        TextView title=new TextView(this); title.setText(getString(R.string.settings)); title.setTextColor(ThemeHelper.text);
        title.setTextSize(26); title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setIncludeFontPadding(false);
        title.setSingleLine(true); title.setEllipsize(android.text.TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams titleLp=new LinearLayout.LayoutParams(0,-2,1);
        titleLp.gravity=Gravity.CENTER_VERTICAL;
        top.addView(title,titleLp);
        root.addView(top);
        String which = getIntent().getStringExtra("section");
        if (which == null) {
            // Summary grouped like the reference design; every row
            // either toggles in place (same binding as its section
            // page) or opens the section that holds the full texts
            // and controls.
            root.addView(section(getString(R.string.section_connection_upper)));
            LinearLayout connectionCard=card(); root.addView(connectionCard);
            summaryRootSwitch=makeSwitch(getString(R.string.root_access),
                cfg.getBoolean("root_enabled",false));
            bindRootSwitch(summaryRootSwitch);
            connectionCard.addView(switchRow(getString(R.string.root_access),
                getString(R.string.settings_off_by_default),summaryRootSwitch,false));
            connectionCard.addView(divider());
            summaryIdentitySwitch=makeSwitch(getString(R.string.allow_agent_identity),
                cfg.getBoolean("allow_agent_identity",false));
            bindIdentitySwitch(summaryIdentitySwitch);
            connectionCard.addView(switchRow(getString(R.string.allow_agent_identity),
                getString(R.string.settings_name_and_logo),summaryIdentitySwitch,false));
            connectionCard.addView(divider());
            connectionCard.addView(navRow(getString(R.string.auth_token),
                "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022",null,
                v->openSection("connection")));

            root.addView(section(getString(R.string.section_display_upper)));
            LinearLayout displayCard=card(); root.addView(displayCard);
            TextView[] themeOut=new TextView[1];
            displayCard.addView(navRow(getString(R.string.theme),themeLabel(),themeOut,
                v->openSection("display")));
            summaryThemeValue=themeOut[0];
            displayCard.addView(divider());
            TextView[] accentOut=new TextView[1];
            displayCard.addView(navRow(getString(R.string.accent_color),accentLabel(),accentOut,
                v->openSection("display")));
            summaryAccentValue=accentOut[0];
            displayCard.addView(divider());
            summaryBlurSwitch=makeSwitch(getString(R.string.enable_blur),
                ThemeHelper.blurEnabled(this));
            bindBlurSwitch(summaryBlurSwitch);
            displayCard.addView(switchRow(getString(R.string.enable_blur),
                getString(R.string.settings_off_by_default),summaryBlurSwitch,false));

            root.addView(section(getString(R.string.section_language_upper)));
            LinearLayout languageCard=card(); root.addView(languageCard);
            TextView[] languageOut=new TextView[1];
            languageCard.addView(navRow(getString(R.string.section_language),
                languageLabel(),languageOut,v->openSection("language")));
            summaryLanguageValue=languageOut[0];

            root.addView(section(getString(R.string.section_history_upper)));
            LinearLayout historyCard=card(); root.addView(historyCard);
            historyCard.addView(navRow(getString(R.string.clear_log),
                getString(R.string.history_hint),null,v->openSection("history")));

            root.addView(section(getString(R.string.section_hidden_clients_upper)));
            LinearLayout clientsCard=card(); root.addView(clientsCard);
            TextView[] hiddenOut=new TextView[1];
            clientsCard.addView(navRow(getString(R.string.section_hidden_clients),
                hiddenClientsSubtitle(),hiddenOut,v->openSection("clients")));
            summaryHiddenValue=hiddenOut[0];

            root.addView(sectionUpper(getString(R.string.section_about)));
            LinearLayout aboutCard=card(); root.addView(aboutCard);
            TextView[] aboutOut=new TextView[1];
            aboutCard.addView(navRow(getString(R.string.app_name),versionSubtitle(),aboutOut,
                v->openSection("about")));
            summaryAboutValue=aboutOut[0];

            scroll.addView(root); setContentView(scroll); restoreState(saved); return;
        }
        title.setText(which.equals("connection") ? getString(R.string.section_connection) : which.equals("display") ? getString(R.string.section_display)
            : which.equals("language") ? getString(R.string.section_language) : which.equals("history") ? getString(R.string.section_history) : which.equals("clients") ? getString(R.string.section_hidden_clients) : getString(R.string.section_about));
        if (which.equals("connection")) {
        root.addView(section(getString(R.string.section_connection_upper)));
        LinearLayout identityCard=card(); root.addView(identityCard);
        LinearLayout nameBlock=contentBlock(); identityCard.addView(nameBlock);
        nameBlock.addView(label(getString(R.string.agent_name)));
        nameBlock.addView(hint(getString(R.string.agent_name_hint)));
        EditText agentName=new EditText(this); styleSettingsInput(agentName);
        agentNameInput=agentName;
        agentName.setContentDescription(getString(R.string.agent_name));
        agentName.setHint(getString(R.string.agent_generic));
        agentName.setText(cfg.getString("agent_name",""));
        agentName.setTextColor(ThemeHelper.text); agentName.setHintTextColor(ThemeHelper.muted);
        nameBlock.addView(agentName);
        Button saveAgentName=new Button(this); saveAgentName.setText(getString(R.string.save_name)); styleButton(saveAgentName,true);
        saveAgentName.setOnClickListener(v->{
            // Same bidi/zero-width hardening as a sent identity name.
            String n = Store.sanitizeAgentName(agentName.getText().toString());
            if (n.isEmpty() && !agentName.getText().toString().trim().isEmpty()) {
                Toast.makeText(this,getString(R.string.invalid_name),Toast.LENGTH_SHORT).show(); return;
            }
            agentName.setText(n);
            cfg.edit().putString("agent_name",n).apply();
            Toast.makeText(this,getString(R.string.name_saved),Toast.LENGTH_SHORT).show();
        });
        nameBlock.addView(saveAgentName);
        nameBlock.addView(hint(getString(R.string.manual_name_priority_hint)));
        identityCard.addView(divider());
        ModernSwitch allowIdentity=makeSwitch(getString(R.string.allow_agent_identity),
            cfg.getBoolean("allow_agent_identity",false));
        bindIdentitySwitch(allowIdentity);
        identityCard.addView(switchRow(getString(R.string.allow_agent_identity),
            getString(R.string.allow_agent_identity_hint),allowIdentity,true));
        identityCard.addView(divider());
        LinearLayout resetBlock=contentBlock(); identityCard.addView(resetBlock);
        Button resetIdentity=new Button(this); resetIdentity.setText(getString(R.string.reset_agent_identity)); styleButton(resetIdentity,true);
        resetIdentity.setOnClickListener(v->{
            // Off the UI thread; disabled meanwhile so a double tap
            // cannot queue a second reset behind the first.
            resetIdentity.setEnabled(false);
            final String okMsg = getString(R.string.agent_identity_reset);
            final String failMsg = getString(R.string.operation_failed);
            new Thread(() -> {
                boolean ok = Store.get(this).resetIdentity();
                runOnUiThread(() -> {
                    resetIdentity.setEnabled(true);
                    Toast.makeText(getApplicationContext(),
                        ok ? okMsg : failMsg, Toast.LENGTH_SHORT).show();
                });
            }).start();
        });
        resetBlock.addView(resetIdentity);

        LinearLayout rootCard=card();
        LinearLayout.LayoutParams rootCardLp=new LinearLayout.LayoutParams(-1,-2);
        rootCardLp.topMargin=dp(16); root.addView(rootCard,rootCardLp);
        ModernSwitch rootSwitch=makeSwitch(getString(R.string.root_access),
            cfg.getBoolean("root_enabled",false));
        bindRootSwitch(rootSwitch);
        rootCard.addView(switchRow(getString(R.string.root_access),
            getString(R.string.root_access_hint)+"\n"+getString(RootShell.isSuAvailable()
                ? R.string.root_available : R.string.root_not_detected),
            rootSwitch,true));

        LinearLayout tokenCard=card();
        LinearLayout.LayoutParams tokenCardLp=new LinearLayout.LayoutParams(-1,-2);
        tokenCardLp.topMargin=dp(16); root.addView(tokenCard,tokenCardLp);
        LinearLayout tokenBlock=contentBlock(); tokenCard.addView(tokenBlock);
        tokenBlock.addView(label(getString(R.string.auth_token)));
        tokenBlock.addView(hint(getString(R.string.auth_token_hint)));
        EditText token=new EditText(this); styleSettingsInput(token);
        token.setHint(getString(R.string.auth_token));
        token.setContentDescription(getString(R.string.auth_token));
        token.setText(Token.get(this));
        token.setTextColor(ThemeHelper.text); token.setHintTextColor(ThemeHelper.muted);
        // Hidden by default and not editable: the token is generated by
        // the app, never typed by hand (a typed token can be weak).
        token.setInputType(android.text.InputType.TYPE_CLASS_TEXT
            | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        token.setFocusable(false);
        token.setLongClickable(false);
        tokenBlock.addView(token);
        Button showToken=new Button(this); showToken.setText(getString(R.string.show_token)); styleButton(showToken,true);
        final boolean[] tokenShown={false};
        showToken.setOnClickListener(v->{
            tokenShown[0]=!tokenShown[0];
            token.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | (tokenShown[0] ? android.text.InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                                 : android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD));
            showToken.setText(getString(tokenShown[0] ? R.string.hide_token : R.string.show_token));
        });
        tokenBlock.addView(showToken);
        Button copyToken=new Button(this); copyToken.setText(getString(R.string.copy_token)); styleButton(copyToken,true);
        copyToken.setOnClickListener(v->{
            android.content.ClipboardManager cm =
                (android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) {
                // Always copy the current token, marked sensitive so the
                // system does not preview it in clipboard UI.
                android.content.ClipData clip =
                    android.content.ClipData.newPlainText("token", Token.get(this));
                android.os.PersistableBundle extras=new android.os.PersistableBundle();
                extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                clip.getDescription().setExtras(extras);
                cm.setPrimaryClip(clip);
            }
            Toast.makeText(this,getString(R.string.token_copied),Toast.LENGTH_SHORT).show();
        });
        tokenBlock.addView(copyToken);
        Button regenToken=new Button(this); regenToken.setText(getString(R.string.regenerate_token)); styleButton(regenToken,true);
        regenToken.setOnClickListener(v->{
            AlertDialog dialog=new AlertDialog.Builder(this,ThemeHelper.dialogTheme())
                .setTitle(getString(R.string.regenerate_token))
                .setMessage(getString(R.string.regenerate_token_message))
                .setPositiveButton(getString(R.string.regenerate_token),(d,w)->{
                    String fresh=Token.regenerate(this);
                    if (fresh != null) token.setText(fresh);
                    Toast.makeText(this,getString(fresh != null
                        ? R.string.token_regenerated : R.string.operation_failed),
                        Toast.LENGTH_SHORT).show();
                }).setNegativeButton(getString(R.string.cancel),null).create();
            dialog.show(); styleDialog(dialog);
        });
        tokenBlock.addView(regenToken);
        tokenBlock.addView(hint(getString(R.string.local_server_hint)));

        }
        if (which.equals("display")) {
        root.addView(section(getString(R.string.section_display_upper)));
        LinearLayout displayCard=card(); root.addView(displayCard);
        ModernSwitch pause=makeSwitch(getString(R.string.pause_autoscroll),
            cfg.getBoolean("pause_scroll",false));
        pause.setOnCheckedChangeListener((b,checked)->cfg.edit().putBoolean("pause_scroll",checked).apply());
        displayCard.addView(switchRow(getString(R.string.pause_autoscroll),
            getString(R.string.pause_autoscroll_hint),pause,true));
        displayCard.addView(divider());
        ModernSwitch enableBlur=makeSwitch(getString(R.string.enable_blur),
            ThemeHelper.blurEnabled(this));
        bindBlurSwitch(enableBlur);
        displayCard.addView(switchRow(getString(R.string.enable_blur),
            getString(R.string.enable_blur_hint),enableBlur,true));
        root.addView(sectionUpper(getString(R.string.command_text_size)));
        LinearLayout sizeCard=card(); root.addView(sizeCard);
        LinearLayout sizeBlock=contentBlock(); sizeCard.addView(sizeBlock);
        SeekBar size=new SeekBar(this); styleSeekBar(size);
        size.setContentDescription(getString(R.string.command_text_size));
        size.setMin(10); size.setMax(18);
        size.setProgress(cfg.getInt("text_size",13));
        TextView sizeVal=hint(size.getProgress()+" sp");
        size.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener(){
            public void onProgressChanged(SeekBar s,int p,boolean u){
                sizeVal.setText(p+" sp"); cfg.edit().putInt("text_size",p).apply();
            }
            public void onStartTrackingTouch(SeekBar s){}
            public void onStopTrackingTouch(SeekBar s){}
        });
        sizeBlock.addView(size); sizeBlock.addView(sizeVal);
        root.addView(sectionUpper(getString(R.string.theme)));
        LinearLayout themeCard=card(); root.addView(themeCard);
        String[][] themes = {{ThemeHelper.AUTO,getString(R.string.theme_auto)},
            {ThemeHelper.LIGHT,getString(R.string.theme_light)},
            {ThemeHelper.DARK,getString(R.string.theme_dark)}};
        String currentTheme = ThemeHelper.choice(this);
        RadioGroup themeGroup=new RadioGroup(this);
        themeGroup.setOrientation(RadioGroup.VERTICAL);
        themeGroup.setContentDescription(getString(R.string.theme));
        themeCard.addView(themeGroup);
        boolean firstTheme=true;
        for (String[] theme : themes) {
            if (!firstTheme) themeGroup.addView(divider());
            firstTheme=false;
            RadioButton rb = new RadioButton(this);
            rb.setText(theme[1]);
            rb.setTextColor(ThemeHelper.text); rb.setTextSize(17); styleRadio(rb);
            rb.setChecked(theme[0].equals(currentTheme));
            final String mode = theme[0];
            rb.setOnClickListener(v -> {
                if (mode.equals(ThemeHelper.choice(this))) return;
                ThemeHelper.save(this, mode);
                recreate();
            });
            themeGroup.addView(rb);
        }
        root.addView(sectionUpper(getString(R.string.accent_color)));
        LinearLayout accentCard=card(); root.addView(accentCard);
        addAccentSelector(accentCard,new String[]{
            getString(R.string.color_green),getString(R.string.color_white),
            getString(R.string.color_black),getString(R.string.color_red),
            getString(R.string.color_orange),getString(R.string.color_yellow),
            getString(R.string.color_blue),getString(R.string.color_purple),
            getString(R.string.color_pink),getString(R.string.color_cyan),
            getString(R.string.color_gray),getString(R.string.color_brown),
            getString(R.string.color_lime),getString(R.string.color_indigo)},
            new String[]{getString(R.string.color_custom),getString(R.string.custom_hex),
            getString(R.string.use_custom_color),getString(R.string.invalid_hex),
            getString(R.string.low_contrast_color)});

        }
        if (which.equals("language")) {
        root.addView(section(getString(R.string.section_language_upper)));
        LinearLayout languageCard=card(); root.addView(languageCard);
        String[][] langs = languageOptions();
        String currentLang = LocaleHelper.choice(this);
        RadioGroup langGroup=new RadioGroup(this);
        langGroup.setOrientation(RadioGroup.VERTICAL);
        langGroup.setContentDescription(getString(R.string.section_language_upper));
        languageCard.addView(langGroup);
        boolean firstLang=true;
        for (String[] lang : langs) {
            if (!firstLang) langGroup.addView(divider());
            firstLang=false;
            RadioButton rb = new RadioButton(this);
            rb.setText(lang[1]);
            rb.setTextColor(ThemeHelper.text); rb.setTextSize(17); styleRadio(rb);
            rb.setChecked(lang[0].equals(currentLang));
            final String code = lang[0];
            rb.setOnClickListener(v -> {
                if (code.equals(LocaleHelper.choice(this))) return;
                LocaleHelper.save(this, code);
                // Refresh the foreground-service notification language.
                try { startService(new Intent(this, EventService.class).putExtra("user_start", true)); } catch (Exception ignored) {}
                recreate();
            });
            langGroup.addView(rb);
        }

        }
        if (which.equals("history")) {
        root.addView(section(getString(R.string.section_history_upper)));
        LinearLayout historyCard=card(); root.addView(historyCard);
        LinearLayout historyBlock=contentBlock(); historyCard.addView(historyBlock);
        historyBlock.addView(label(getString(R.string.clear_log)));
        historyBlock.addView(hint(getString(R.string.history_hint)));
        Button clear=new Button(this); clear.setText(getString(R.string.clear_log)); styleButton(clear,true);
        clear.setOnClickListener(v->{
            AlertDialog dialog=new AlertDialog.Builder(this,ThemeHelper.dialogTheme())
                .setTitle(getString(R.string.clear_log))
                .setMessage(getString(R.string.clear_log_message))
                .setPositiveButton(getString(R.string.clear),(d,w)->{
                    // Close the root shell first, synchronously, so
                    // no queued root exec can run during/after the
                    // wipe; the wipe itself (history/output file
                    // deletion, fsyncs, token regeneration) runs off
                    // the UI thread.
                    RootShell.get().close();
                    clear.setEnabled(false);
                    final String okMsg = getString(R.string.log_cleared);
                    final String failMsg = getString(R.string.operation_failed);
                    new Thread(() -> {
                        boolean cleared = Store.get(this).clearAllPrivateData();
                        runOnUiThread(() -> {
                            clear.setEnabled(true);
                            Toast.makeText(getApplicationContext(),
                                cleared ? okMsg : failMsg,
                                Toast.LENGTH_SHORT).show();
                        });
                    }).start();
                }).setNegativeButton(getString(R.string.cancel),null).create();
            dialog.show(); styleDialog(dialog);
        });
        historyBlock.addView(clear);

        }
        if (which.equals("clients")) {
            root.addView(section(getString(R.string.section_hidden_clients_upper)));
            LinearLayout clientsCard=card(); root.addView(clientsCard);
            java.util.Set<String> hidden = new java.util.TreeSet<>(
                cfg.getStringSet("hidden_clients", new java.util.HashSet<>()));
            if (hidden.isEmpty()) {
                LinearLayout emptyBlock=contentBlock(); clientsCard.addView(emptyBlock);
                emptyBlock.addView(hint(getString(R.string.no_hidden_clients)));
            }
            boolean firstClient=true;
            for (String c : hidden) {
                LinearLayout entry = new LinearLayout(this);
                entry.setOrientation(LinearLayout.VERTICAL);
                if (!firstClient) entry.addView(divider());
                firstClient=false;
                LinearLayout row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setMinimumHeight(dp(72));
                row.setPaddingRelative(dp(20),dp(10),dp(16),dp(10));
                TextView name = label(c);
                row.addView(name, new LinearLayout.LayoutParams(0, -2, 1));
                Button show = new Button(this); show.setText(getString(R.string.show)); styleButton(show,false);
                show.setContentDescription(getString(R.string.show) + " " + c);
                final String client = c;
                show.setOnClickListener(v -> {
                    java.util.Set<String> saved2 = new java.util.HashSet<>(
                        cfg.getStringSet("hidden_clients", new java.util.HashSet<>()));
                    saved2.remove(client);
                    cfg.edit().putStringSet("hidden_clients", saved2).apply();
                    entry.setVisibility(View.GONE);
                    Toast.makeText(this, getString(R.string.client_visible_again), Toast.LENGTH_SHORT).show();
                });
                row.addView(show);
                entry.addView(row);
                clientsCard.addView(entry);
            }
        }
        if (which.equals("about")) {
        root.addView(sectionUpper(getString(R.string.section_about)));
        String ver = "";
        int code = 0;
        try {
            android.content.pm.PackageInfo pi=getPackageManager().getPackageInfo(getPackageName(),0);
            ver=pi.versionName; code=pi.versionCode;
        } catch (Exception ignored) {}
        LinearLayout hero=new LinearLayout(this);
        hero.setOrientation(LinearLayout.VERTICAL);
        hero.setGravity(Gravity.CENTER_HORIZONTAL);
        hero.setPadding(dp(20),dp(28),dp(20),dp(24));
        hero.setBackground(cardBg(ThemeHelper.hero,28));
        hero.setClipToOutline(true);
        hero.setOutlineProvider(android.view.ViewOutlineProvider.BACKGROUND);
        root.addView(hero);
        ImageView icon=new ImageView(this);
        icon.setImageResource(R.mipmap.ic_launcher);
        icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
        hero.addView(icon,new LinearLayout.LayoutParams(dp(84),dp(84)));
        TextView appName=new TextView(this);
        appName.setText(getString(R.string.app_name)); appName.setTextColor(ThemeHelper.text);
        appName.setTextSize(24); appName.setTypeface(Typeface.DEFAULT_BOLD);
        appName.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams nameLp=new LinearLayout.LayoutParams(-1,-2);
        nameLp.topMargin=dp(16); hero.addView(appName,nameLp);
        TextView versionPill=new TextView(this);
        versionPill.setText(ver); versionPill.setTextColor(ThemeHelper.accent);
        versionPill.setTextSize(13); versionPill.setTypeface(Typeface.DEFAULT_BOLD);
        versionPill.setGravity(Gravity.CENTER);
        versionPill.setPadding(dp(12),dp(4),dp(12),dp(4));
        versionPill.setBackground(cardBg(ThemeHelper.pillBg,999));
        LinearLayout.LayoutParams pillLp=new LinearLayout.LayoutParams(-2,-2);
        pillLp.topMargin=dp(10); hero.addView(versionPill,pillLp);
        TextView desc=new TextView(this);
        desc.setText(getString(R.string.about_text)); desc.setTextColor(ThemeHelper.output);
        desc.setTextSize(15); desc.setGravity(Gravity.CENTER); desc.setLineSpacing(0,1.15f);
        LinearLayout.LayoutParams descLp=new LinearLayout.LayoutParams(-1,-2);
        descLp.topMargin=dp(16); hero.addView(desc,descLp);
        LinearLayout info=card();
        LinearLayout.LayoutParams infoLp=new LinearLayout.LayoutParams(-1,-2);
        infoLp.topMargin=dp(16); root.addView(info,infoLp);
        info.addView(infoRow(getString(R.string.about_version),ver+" ("+code+")"));
        info.addView(divider());
        info.addView(infoRow(getString(R.string.about_package),getPackageName()));
        info.addView(divider());
        info.addView(infoRow(getString(R.string.about_android),
            android.os.Build.VERSION.RELEASE+" (API "+android.os.Build.VERSION.SDK_INT+")"));
        info.addView(divider());
        info.addView(infoRow(getString(R.string.about_license),"GPL-3.0"));
        }
        scroll.addView(root);
        setContentView(scroll);
        restoreState(saved);
    }
    private void restoreState(Bundle saved) {
        if (saved == null) return;
        if (agentNameInput != null && saved.containsKey("agent_name_text"))
            agentNameInput.setText(saved.getString("agent_name_text"));
        if (hexInput != null && saved.containsKey("hex_text"))
            hexInput.setText(saved.getString("hex_text"));
        final int y = saved.getInt("scroll_y", 0);
        if (settingsScroll != null && y > 0)
            settingsScroll.post(() -> settingsScroll.scrollTo(0, y));
    }
    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        if (settingsScroll != null) out.putInt("scroll_y", settingsScroll.getScrollY());
        if (agentNameInput != null) out.putString("agent_name_text", agentNameInput.getText().toString());
        if (hexInput != null) out.putString("hex_text", hexInput.getText().toString());
    }
}
