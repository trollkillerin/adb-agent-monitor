// SPDX-FileCopyrightText: 2026 trollkillerin
// SPDX-License-Identifier: GPL-3.0-only
package org.adbagentmonitor;

import android.app.LocaleManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.os.Build;
import android.os.LocaleList;

import java.util.Locale;

/**
 * App language selection without external dependencies.
 *
 * The choice ("auto" or a supported language code: en, es, zh, pt, fr,
 * de, it, ja, ko, ru, hi, ar, in) is stored in the "cfg"
 * preferences. Activities and the foreground service wrap their base
 * context with the chosen locale in attachBaseContext(), so every
 * getString() call, dialog, toast and the service notification resolve
 * in that language on all supported Android versions (API 26+).
 *
 * "auto" applies no override: the system language decides, falling back
 * to the English base resources for unsupported languages.
 *
 * On Android 13+ (API 33) the choice is also mirrored to the platform
 * per-app locales API (LocaleManager) so the system Settings screen
 * shows the same language; the wrapper above remains the source of
 * truth so behavior is identical on older versions. The supported set
 * is declared in res/xml/locales_config.xml.
 *
 * The process-wide default locale is never mutated: code that needs a
 * locale reads it from the wrapped context's configuration instead, so
 * nothing leaks into other components or survives a language change.
 */
final class LocaleHelper {
    static final String PREF_KEY = "app_language";
    static final String AUTO = "auto";
    private static final String[] SUPPORTED =
        {"en", "es", "zh", "pt", "fr", "de", "it", "ja", "ko", "ru", "hi", "ar", "in"};

    private LocaleHelper() {}

    static String choice(Context context) {
        SharedPreferences cfg = context.getSharedPreferences("cfg", Context.MODE_PRIVATE);
        String value = cfg.getString(PREF_KEY, AUTO);
        if (value != null) {
            for (String code : SUPPORTED) if (code.equals(value)) return value;
        }
        return AUTO;
    }

    /** The locale resources actually resolve in for this context. */
    static Locale currentLocale(Context context) {
        LocaleList locales = context.getResources().getConfiguration().getLocales();
        return locales.isEmpty() ? Locale.getDefault() : locales.get(0);
    }

    static Context wrap(Context base) {
        String choice = choice(base);
        if (AUTO.equals(choice)) return base;
        Locale locale = "zh".equals(choice)
                ? Locale.SIMPLIFIED_CHINESE
                : Locale.forLanguageTag("in".equals(choice) ? "id" : choice);
        Configuration config = new Configuration(base.getResources().getConfiguration());
        config.setLocale(locale);
        config.setLocales(new LocaleList(locale));
        config.setLayoutDirection(locale);
        return base.createConfigurationContext(config);
    }

    static void save(Context context, String choice) {
        context.getSharedPreferences("cfg", Context.MODE_PRIVATE)
                .edit().putString(PREF_KEY, choice).apply();
        if (Build.VERSION.SDK_INT >= 33) {
            try {
                LocaleManager manager = context.getSystemService(LocaleManager.class);
                if (manager != null) {
                    if (AUTO.equals(choice)) {
                        manager.setApplicationLocales(LocaleList.getEmptyLocaleList());
                    } else if ("zh".equals(choice)) {
                        manager.setApplicationLocales(
                                LocaleList.forLanguageTags("zh-CN"));
                    } else {
                        manager.setApplicationLocales(LocaleList.forLanguageTags(
                                "in".equals(choice) ? "id" : choice));
                    }
                }
            } catch (Exception ignored) {
                // The persisted preference + wrapper still apply the language.
            }
        }
    }
}
