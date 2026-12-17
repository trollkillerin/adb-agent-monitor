// SPDX-FileCopyrightText: 2026 trollkillerin
// SPDX-License-Identifier: GPL-3.0-only
package org.adbagentmonitor;
import android.app.Activity;
import android.content.Context;
import android.content.res.Configuration;
import android.app.AlertDialog;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.content.res.ColorStateList;
import android.os.Build;
import android.view.View;
import android.view.Window;
import android.view.WindowInsetsController;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ListView;

/** Persistent Automatic/Light/Dark choice and the palette used by the
 *  programmatic UI. Automatic follows the system uiMode. */
public final class ThemeHelper {
    public static final String AUTO="auto", LIGHT="light", DARK="dark";
    public static boolean dark=true;
    public static int bg, surface, hero, text, secondary, muted, output, accent, error;
    // Semantic indicators stay fixed and never follow the accent color.
    public static int statusConnected, statusDisconnected, promptSuccess;
    public static int glass, glassStrong, stroke, cardStroke;
    public static int buttonDisabled, buttonPressed, buttonFocused, buttonNormal, buttonText;
    public static int switchTrackOff, switchTrackDisabled, switchStrokeDisabled;
    public static int switchThumbOff, switchThumbOn, seekTrack, pillBg;
    private ThemeHelper(){}
    public static String choice(Context c){
        String v=c.getSharedPreferences("cfg",Context.MODE_PRIVATE).getString("theme_mode",AUTO);
        return LIGHT.equals(v)||DARK.equals(v)?v:AUTO;
    }
    public static void save(Context c,String v){
        c.getSharedPreferences("cfg",Context.MODE_PRIVATE).edit().putString("theme_mode",v).apply();
    }
    /** Glass blur is OFF by default: bubbles keep only their
     *  translucent fill (no RenderEffect blur, no backdrop bitmap
     *  work) unless the user explicitly enables blur in Settings. */
    public static boolean blurEnabled(Context c){
        return c.getSharedPreferences("cfg",Context.MODE_PRIVATE)
            .getBoolean("enable_blur",false);
    }
    public static boolean saveBlurEnabled(Context c,boolean enabled){
        return c.getSharedPreferences("cfg",Context.MODE_PRIVATE).edit()
            .putBoolean("enable_blur",enabled).commit();
    }
    public static boolean isDark(Context c){
        String v=choice(c);
        if (LIGHT.equals(v)) return false;
        if (DARK.equals(v)) return true;
        return (c.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
            == Configuration.UI_MODE_NIGHT_YES;
    }
    public static boolean init(Context c){
        dark=isDark(c);
        if (dark) {
            bg=Color.BLACK; surface=0xFF111111; hero=surface; text=Color.WHITE;
            secondary=0xFF9A9AA3; muted=0xFF6E6E73; output=0xFFC7C7CC;
            error=0xFFFF5252;
            statusConnected=0xFF00E676; statusDisconnected=0xFFB0B5BA; promptSuccess=0xFF00E676;
            glass=0x1AFFFFFF; glassStrong=0x26FFFFFF; stroke=0x40FFFFFF; cardStroke=0x33FFFFFF;
            buttonDisabled=0xFF1C1C1E; switchTrackOff=0xFF2C2C2E; seekTrack=0xFF2C2C2E; switchThumbOff=0xFFC7C7CC; switchTrackDisabled=0xFF1C1C1E;
            switchStrokeDisabled=0xFF3A3A3C;

        } else {
            bg=0xFFF2F2F7; surface=Color.WHITE; hero=surface; text=0xFF111114;
            secondary=0xFF5F6368; muted=0xFF74777D; output=0xFF34373C;
            error=0xFFD32F2F;
            statusConnected=0xFF008A4B; statusDisconnected=0xFFB0B5BA; promptSuccess=0xFF008A4B;
            glass=0xB3FFFFFF; glassStrong=0xE6FFFFFF; stroke=0x33000000; cardStroke=0x1F000000;
            buttonDisabled=0xFFE3E5E8; switchTrackOff=0xFFD8DCE2; seekTrack=0xFFD8DCE2; switchThumbOff=Color.WHITE; switchTrackDisabled=0xFFE3E5E8;
            switchStrokeDisabled=0xFFC4C8CE;

        }
        applyAccent(c);
        return dark;
    }

    // One exact RGB per preset accent, identical in light and dark:
    // no per-theme tones. The only theme rule is visibility of the
    // neutrals: white is hidden in light (effective black) and black
    // is hidden in dark (effective white), see effectiveAccent().
    // Every accent surface uses this same RGB; states may vary only
    // its alpha or border width. Columns: key, exact RGB.
    private static final Object[][] ACCENTS={
        {"green",0xFF00E676},
        {"white",0xFFFFFFFF},
        {"black",0xFF111114},
        {"red",0xFFFF5252},
        {"orange",0xFFFF9F0A},
        {"yellow",0xFFFFD60A},
        {"blue",0xFF64B5F6},
        {"purple",0xFFBA68C8},
        {"pink",0xFFF48FB1},
        {"cyan",0xFF4DD0E1},
        {"gray",0xFFBDBDBD},
        {"brown",0xFFA9714B},
        {"lime",0xFFAEEA00},
        {"indigo",0xFF7986CB},
    };
    public static String accentChoice(Context c){
        String v=c.getSharedPreferences("cfg",Context.MODE_PRIVATE).getString("accent_color","green");
        if("custom".equals(v)) return v;
        for(Object[] a:ACCENTS) if(a[0].equals(v)) return v;
        return "green";
    }
    public static int customAccentRgb(Context c){
        int rgb=c.getSharedPreferences("cfg",Context.MODE_PRIVATE)
            .getInt("custom_accent_rgb",0x00E676)&0xFFFFFF;
        return Color.rgb(Color.red(rgb),Color.green(rgb),Color.blue(rgb));
    }
    public static boolean saveCustomAccent(Context c,int rgb){
        return c.getSharedPreferences("cfg",Context.MODE_PRIVATE).edit()
            .putString("accent_color","custom")
            .putInt("custom_accent_rgb",rgb&0xFFFFFF).commit();
    }
    /** Exact custom white/black follow the same rule as the named colors:
     *  white becomes near-black in the light theme, and both near-black
     *  (#111114) and pure black (#000000) become white in the dark theme.
     *  Any other custom color that would be illegible against the current
     *  theme background (for example a mid gray chosen in one theme and
     *  then viewed in the other) is blended toward white on dark or toward
     *  black on light, keeping its hue, until it reaches a 4.5:1 contrast
     *  ratio. The stored HEX itself is never rewritten. */
    public static int effectiveCustomAccent(Context c){
        return effectiveCustomRgb(customAccentRgb(c),isDark(c));
    }
    public static int effectiveCustomRgb(int rgb,boolean darkTheme){
        if(rgb==Color.WHITE && !darkTheme) return 0xFF111114;
        if((rgb==0xFF111114 || rgb==Color.BLACK) && darkTheme) return Color.WHITE;
        int bgColor=darkTheme?Color.BLACK:0xFFF2F2F7;
        if(contrastRatio(rgb,bgColor)>=4.5) return rgb;
        int target=darkTheme?Color.WHITE:Color.BLACK;
        for(int step=1;step<=20;step++){
            float f=step/20f;
            int blended=Color.rgb(
                Math.round(Color.red(rgb)+(Color.red(target)-Color.red(rgb))*f),
                Math.round(Color.green(rgb)+(Color.green(target)-Color.green(rgb))*f),
                Math.round(Color.blue(rgb)+(Color.blue(target)-Color.blue(rgb))*f));
            if(contrastRatio(blended,bgColor)>=4.5) return blended;
        }
        return target;
    }
    public static double contrastRatio(int a,int b){
        double la=relativeLuminance(a), lb=relativeLuminance(b);
        return (Math.max(la,lb)+0.05)/(Math.min(la,lb)+0.05);
    }
    private static double relativeLuminance(int color){
        double r=linear(Color.red(color)), g=linear(Color.green(color)), b=linear(Color.blue(color));
        return 0.2126*r+0.7152*g+0.0722*b;
    }
    private static double linear(int channel){
        double v=channel/255.0;
        return v<=0.04045?v/12.92:Math.pow((v+0.055)/1.055,2.4);
    }
    public static void saveAccent(Context c,String v){
        c.getSharedPreferences("cfg",Context.MODE_PRIVATE).edit().putString("accent_color",v).apply();
    }
    public static boolean accentAvailable(String key,boolean darkTheme){
        if ("white".equals(key)) return darkTheme;
        if ("black".equals(key)) return !darkTheme;
        return true;
    }
    /** Effective accent: white becomes black in the light theme and black
     *  becomes white in the dark theme, including Automatic system changes. */
    public static String effectiveAccent(Context c){
        String v=accentChoice(c);
        boolean darkTheme=isDark(c);
        if ("white".equals(v) && !darkTheme) return "black";
        if ("black".equals(v) && darkTheme) return "white";
        return v;
    }
    public static String[] accentKeys(){
        java.util.List<String> keys=new java.util.ArrayList<>();
        for(Object[] a:ACCENTS) if(accentAvailable((String)a[0],dark)) keys.add((String)a[0]);
        return keys.toArray(new String[0]);
    }
    public static int accentSwatch(Context c,String key){
        if("custom".equals(key)) return effectiveCustomAccent(c);
        for(Object[] a:ACCENTS) if(a[0].equals(key)) return (Integer)a[1];
        return accent;
    }
    public static int accentAlpha(int alpha){
        return Color.argb(alpha,Color.red(accent),Color.green(accent),Color.blue(accent));
    }
    private static int withAlpha(int color,int alpha){
        return Color.argb(alpha,Color.red(color),Color.green(color),Color.blue(color));
    }
    private static void applyAccent(Context c){
        String key=effectiveAccent(c);
        Object[] row=ACCENTS[0];
        for(Object[] a:ACCENTS) if(a[0].equals(key)) row=a;
        accent="custom".equals(key)?effectiveCustomAccent(c):(Integer)row[1];
        // Alpha-only derivatives: RGB channels are exactly accent's channels.
        // About hero is a neutral card: exactly the info-card surface,
        // never tinted by the accent. The version pill keeps the accent.
        hero=surface;
        buttonNormal=accentAlpha(dark?0x29:0x1F);
        buttonFocused=accentAlpha(dark?0x40:0x33);
        buttonPressed=accentAlpha(dark?0x5C:0x4D);
        buttonText=accent;
        pillBg=accentAlpha(dark?0x26:0x1F);
        double lum=(0.2126*Color.red(accent)+0.7152*Color.green(accent)
            +0.0722*Color.blue(accent))/255.0;
        // The switch thumb is a neutral contrast element, not an accent fill.
        switchThumbOn=lum>0.55?0xFF111114:Color.WHITE;
    }
    private static GradientDrawable rounded(Context c,int color,float radiusDp,int strokeColor){
        GradientDrawable d=new GradientDrawable();
        d.setShape(GradientDrawable.RECTANGLE);
        d.setCornerRadius(radiusDp*c.getResources().getDisplayMetrics().density);
        d.setColor(color);
        if(strokeColor!=0) d.setStroke(Math.max(1,Math.round(c.getResources().getDisplayMetrics().density)),strokeColor);
        return d;
    }
    /** Cursor and selection use the exact accent RGB; highlight is alpha-only. */
    public static void styleTextInput(EditText input){
        input.setHighlightColor(accentAlpha(0x40));
        if(Build.VERSION.SDK_INT>=29){
            GradientDrawable cursor=new GradientDrawable();
            cursor.setShape(GradientDrawable.RECTANGLE);
            cursor.setColor(accent);
            cursor.setSize(Math.max(1,Math.round(2*input.getResources().getDisplayMetrics().density)),0);
            input.setTextCursorDrawable(cursor);
            GradientDrawable handle=new GradientDrawable();
            handle.setShape(GradientDrawable.OVAL);
            handle.setColor(accent);
            int size=Math.round(24*input.getResources().getDisplayMetrics().density);
            handle.setSize(size,size);
            input.setTextSelectHandle(handle);
            input.setTextSelectHandleLeft(handle);
            input.setTextSelectHandleRight(handle);
        }
    }
    /** Scrollbar thumb is always neutral light gray, independent of
     *  accent and theme; its track stays transparent. */
    public static void styleScrollable(View view){
        if(Build.VERSION.SDK_INT>=29){
            GradientDrawable thumb=rounded(view.getContext(),0x99BDBDBD,999,0);
            view.setVerticalScrollbarThumbDrawable(thumb);
            view.setVerticalScrollbarTrackDrawable(new ColorDrawable(Color.TRANSPARENT));
        }
    }
    /** Menus/dialogs: neutral text, exact accent for the positive action,
     *  and alpha-only accent for list selection and button ripple. */
    public static AlertDialog showDialog(AlertDialog.Builder builder){
        AlertDialog dialog=builder.create();
        dialog.show();
        Context c=dialog.getContext();
        if(dialog.getWindow()!=null)
            dialog.getWindow().setBackgroundDrawable(rounded(c,surface,24,cardStroke));
        ListView list=dialog.getListView();
        if(list!=null){
            list.setSelector(new ColorDrawable(pillBg));
            list.setDivider(new ColorDrawable(cardStroke));
            list.setDividerHeight(Math.max(1,Math.round(c.getResources().getDisplayMetrics().density)));
            styleScrollable(list);
        }
        for(int which:new int[]{AlertDialog.BUTTON_POSITIVE,AlertDialog.BUTTON_NEGATIVE,AlertDialog.BUTTON_NEUTRAL}){
            Button b=dialog.getButton(which);
            if(b==null) continue;
            b.setAllCaps(false);
            b.setMinHeight(Math.round(48*c.getResources().getDisplayMetrics().density));
            b.setTextColor(which==AlertDialog.BUTTON_POSITIVE?accent:output);
            int padH=Math.round(16*c.getResources().getDisplayMetrics().density);
            int padV=Math.round(10*c.getResources().getDisplayMetrics().density);
            b.setPadding(padH,padV,padH,padV);
            b.setBackground(new RippleDrawable(ColorStateList.valueOf(pillBg),null,
                rounded(c,surface,999,0)));
        }
        return dialog;
    }
    /** Real edge-to-edge: the full-screen gradient is the window/root
     *  background and both system bars are transparent over it. Content
     *  keeps clear of the bars through window-insets padding. */
    public static void applyWindow(Activity a){
        init(a);
        Window w=a.getWindow();
        if (Build.VERSION.SDK_INT>=30) w.setDecorFitsSystemWindows(false);
        w.setStatusBarColor(Color.TRANSPARENT);
        w.setNavigationBarColor(Color.TRANSPARENT);
        if (Build.VERSION.SDK_INT>=29) {
            w.setStatusBarContrastEnforced(false);
            w.setNavigationBarContrastEnforced(false);
        }
        w.setBackgroundDrawable(screenGradient());
        View decor=w.getDecorView();
        int flags=decor.getSystemUiVisibility();
        flags|=View.SYSTEM_UI_FLAG_LAYOUT_STABLE
            |View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
            |View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION;
        if (dark) flags&=~(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        else flags|=View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
        decor.setSystemUiVisibility(flags);
        if (Build.VERSION.SDK_INT>=30 && w.getInsetsController()!=null) {
            int appearance=dark?0:(WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                |WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
            w.getInsetsController().setSystemBarsAppearance(appearance,
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                |WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
        }
    }
    /** Full-screen background: gray at the very top (behind the status
     *  bar) easing into the page background; black in the dark theme. */
    public static GradientDrawable screenGradient(){
        GradientDrawable d=new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
            dark?new int[]{0xFF000000,0xFF000000}
                :new int[]{0xFFCED3DA,0xFFCED3DA,0xFFDEE2E8,0xFFF2F2F7,0xFFF2F2F7});
        if (!dark && Build.VERSION.SDK_INT>=29)
            d.setColors(new int[]{0xFFCED3DA,0xFFCED3DA,0xFFDEE2E8,0xFFF2F2F7,0xFFF2F2F7},
                new float[]{0f,0.035f,0.16f,0.30f,1f});
        return d;
    }
    public static int dialogTheme(){
        return dark?android.R.style.Theme_Material_Dialog_Alert
                   :android.R.style.Theme_Material_Light_Dialog_Alert;
    }
    // BOTTOM_TOP header overlay: transparent at the bottom fading to the
    // solid top color, matching the full-screen gradient behind the
    // transparent status bar.
    public static int headerTopColor(){ return dark?0xFF000000:0xFFCED3DA; }
    public static int[] headerGradient(){
        return dark?new int[]{0x00000000,0x59222222,0x99000000,0xFF000000}
                   :new int[]{0x00F2F2F7,0x59DEE2E8,0x99CED3DA,0xFFCED3DA};
    }
}
