# tachyk brand assets

![tachyk primary logo](stacked/color/tachyk-stacked-color.svg)

The primary logo is the [stacked color logo](stacked/color/tachyk-stacked-color.svg).
Use it by default, including for project directories and CNCF submissions.

## Choosing a file

| Layout | Use |
| --- | --- |
| `stacked/` | Primary logo for posters, covers, square or portrait layouts, and project listings. |
| `horizontal/` | Website headers, banners, letterheads, and other wide spaces. |
| `icon/` | Avatars, app icons, and small spaces where the name tachyk is already present or does not fit. |

| Version | Use |
| --- | --- |
| `color/` | Default version for white and other light backgrounds. |
| `black/` | Single-color printing, engraving, and grayscale material on light backgrounds. |
| `white/` | Dark backgrounds only. Do not use the reversed white logo for the CNCF submission. |

Files are stored as `<layout>/<variant>/tachyk-<layout>-<variant>...`:

- `.svg`: vector artwork for websites and design software. The wordmark is converted to paths, so no fonts are required.
- `.pdf`: vector artwork for print. Send `stacked/color/tachyk-stacked-color.pdf` to the print shop unless another layout or color is needed. The page is cropped to the artwork; leave clear space when placing it in a layout.
- `-512.png`, `-1024.png`, `-2048.png`: transparent PNG images for applications that do not support vectors. The number is the length of the longer side in pixels; the other side preserves the original proportions. Use the smallest of the three sizes that is large enough for the intended display.

## Clear space and minimum size

All files are cropped closely to the artwork. Leave clear space on all four sides equal to at least one quarter of the logo's height. For example, a logo 40 mm high needs at least 10 mm of clear space around it. Keep text, images, and other graphics out of this area.

| Layout | Minimum screen size | Minimum print size |
| --- | --- | --- |
| Stacked | 128 px high | 30 mm high |
| Horizontal | 140 px wide | 35 mm wide |
| Icon | 32 px wide | 12 mm wide |

Scale the logo proportionally. Do not stretch, rotate, crop, recolor, outline, or add effects to it. Choose a background that provides good contrast.

## Colors

| Color | HEX | RGB | Approximate CMYK |
| --- | --- | --- | --- |
| Dark blue (symbol) | `#1a3555` | 26, 53, 85 | 69, 38, 0, 67 |
| Light blue (symbol) | `#00b9f9` | 0, 185, 249 | 100, 26, 0, 2 |
| Near black (color wordmark) | `#0e1116` | 14, 17, 22 | 36, 23, 0, 91 |
| Black (single-color version) | `#000000` | 0, 0, 0 | 0, 0, 0, 100 |
| White (reversed version) | `#ffffff` | 255, 255, 255 | 0, 0, 0, 0 (white ink when printing on dark material) |

The supplied files use RGB colors. CMYK values are approximate mathematical conversions. The print shop should convert the artwork for the chosen paper and printing process, and match the result to the HEX reference or to a Pantone proof before the full print run.

## Trademark

The tachyk™ name and logo are trademarks of Johann Helbling. These logos are not licensed under the [Apache License, Version 2.0](../../LICENSE) that covers the project's code; see section 6 of that license. See the [Trademark Policy](../../TRADEMARKS.md); for permission to use the logo, contact [licensing@tachyk.dev](mailto:licensing@tachyk.dev).
