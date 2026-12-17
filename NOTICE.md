<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

# Asset provenance and notices

Copyright (C) 2026 trollkillerin.

ADB Agent Monitor is distributed under GPL-3.0-only (see
[LICENSE](LICENSE)), except for the one third-party graphic asset
identified below, which remains under its own license. Every graphic
asset in this repository is listed here; if an asset is not listed,
it does not belong in the repository.

## Original assets (GPL-3.0-only)

| Asset | Origin | License |
| --- | --- | --- |
| `app/src/main/res/drawable/ic_agent.xml` | Original vector (terminal prompt glyph) drawn for this project | GPL-3.0-only |
| `app/src/main/res/drawable/ic_launcher_background.xml` | Original dark adaptive-icon background drawn for this project | GPL-3.0-only |
| `app/src/main/res/drawable/ic_launcher_foreground.xml` | Original adaptive-icon terminal prompt glyph drawn for this project | GPL-3.0-only |
| `app/src/main/res/drawable/ic_launcher_monochrome.xml` | Original monochrome (themed icon) layer of the same prompt mark, drawn for this project | GPL-3.0-only |
| `app/src/main/res/drawable/ic_notification.xml` | Original monochrome notification icon (terminal prompt) drawn for this project | GPL-3.0-only |
| `app/src/main/res/drawable/ic_search.xml` | Original magnifying-glass vector drawn for this project | GPL-3.0-only |
| `app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml` | Adaptive-icon definition referencing the three original layers above | GPL-3.0-only |
| `docs/assets/icon.svg` | Original terminal prompt glyph drawn for this project | GPL-3.0-only |
| `docs/assets/badges/version.svg` | Original badge drawn for this project | GPL-3.0-only |
| `docs/assets/badges/android.svg` | Original badge drawn for this project | GPL-3.0-only |
| `docs/assets/badges/root.svg` | Original badge drawn for this project | GPL-3.0-only |
| `docs/assets/badges/license.svg` | Original badge drawn for this project | GPL-3.0-only |
| `docs/assets/badges/asset.svg` | Original badge drawn for this project | GPL-3.0-only |
| `docs/assets/badges/languages.svg` | Original badge drawn for this project | GPL-3.0-only |
| `docs/assets/badges/built-by-ai.svg` | Original badge drawn for this project | GPL-3.0-only |
| `docs/assets/screenshots/screenshot-1-working.png` | Real screenshot of this app (English, fictional example data, system bars cropped) | GPL-3.0-only |
| `docs/assets/screenshots/screenshot-2-connected.png` | Real screenshot of this app (English, fictional example data, system bars cropped) | GPL-3.0-only |
| `docs/assets/screenshots/screenshot-3-settings.png` | Real screenshot of this app (English, fictional example data, system bars cropped) | GPL-3.0-only |
| `docs/assets/screenshots/screenshot-4-display.png` | Real screenshot of this app (English, fictional example data, system bars cropped) | GPL-3.0-only |

## Third-party asset (Apache License 2.0)

| Asset | Origin | License |
| --- | --- | --- |
| `app/src/main/res/drawable/ic_settings_qs.xml` | Material Symbols "settings" gear icon by Google LLC, Filled style (FILL 1, wght 400, GRAD 0, opsz 24), exact official path data from the Material Symbols "settings" icon. Path data is unchanged; only the fill color is set (white) and the UI applies the neutral theme text tint at runtime. | Apache License 2.0 |

Material Symbols "settings" icon: Copyright Google LLC. Licensed
under the Apache License, Version 2.0 (the "License"); you may not use
this file except in compliance with the License. The full license
text is included in this repository at
[`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt) (hash-pinned by
`tools/check_repo.py`) and ships inside every APK at
`assets/licenses/Apache-2.0.txt`, next to
`assets/licenses/NOTICE.txt` (source: `LICENSES/NOTICE.txt`), because
the gear is redistributed in the APK. You may also obtain a copy of
the License at <https://www.apache.org/licenses/LICENSE-2.0>.

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
implied. See the License for the specific language governing
permissions and limitations under the License.

No vendor-extracted icons, personal avatar or videos, signing
keystore, or personal configuration are included in this repository.
The only screenshots are the four listed above, taken from this app
with fictional example data.

The elastic press-and-bounce button feedback is an original
implementation in this codebase (scale, drag resistance, directional
stretch and an OvershootInterpolator). Behavioral parameters were
chosen with reference to publicly documented values; no vendor code,
resources or text are included, and the feature is described
generically. This project is not affiliated with or endorsed by any
device manufacturer or UI vendor.

Independent project; no official affiliation with any AI provider,
device manufacturer, or UI vendor. Material Symbols is a Google icon
set; its use here under the Apache License 2.0 does not imply
endorsement by Google.
