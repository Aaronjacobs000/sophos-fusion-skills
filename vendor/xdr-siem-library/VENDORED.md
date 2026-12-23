# Vendored: Unofficial Sophos Fusion XDR and SIEM Library

- Upstream: https://github.com/Aaronjacobs000/sophos-xdr-siem-library
- Commit: 28b6b1e30affbc40ef274281271b3a97592813c8
- Synced: 2026-12-23
- License: MIT, see `LICENSE` in this folder. `ATTRIBUTIONS.md` credits gitleaks (MIT) for `studio/core/gitleaks-rule.js` and `studio/core/gitleaks.js`, and says where `studio/core/schema-data.js` comes from.
- Files: every file in `studio/core`, and `studio/app/plan.js`, copied without changes. The scripts import them through `lib/xsl.mjs` only.
- Why vendored: the parsers and detection-rules skills run the library's emulator, schema data, rule query reader and parser generator offline, with no `npm install` and no download at run time.

To update, run `node tools/sync-library.mjs <library clone> --sha <commit on main>`, then `node --test` and `node tools/check-vendor.mjs`. CI checks every hash below, and a weekly job fails when the library's main branch differs.

| File | sha256 |
| --- | --- |
| `studio/core/addsteps.js` | `a18f3310b9141a55eb34d5d46357207eec4c9207382ed42bce2ec58f7f3ab33e` |
| `studio/core/auth0-log-types.js` | `efbd284c99c2cdcaa6d3e123a77ce40a1970c86cd0925c8815f4c99397e647d9` |
| `studio/core/detect.js` | `530b0a16475bcb2c53a48aa303b361c17e2e0e54ae485a758e314a49f5e399e4` |
| `studio/core/engine.js` | `12f5c252e6588d9b383ecea00c12c29069133f385c6fc7027f9815c5a87e2209` |
| `studio/core/formats.js` | `a18e51c87295b95905ab7945941b5ed001857bd1863e8a0b8a78f3f76099ac22` |
| `studio/core/functions.js` | `ac39d8d9d90e5a253d993cdf1383c0dd697bff2c2477cc355cfca87a45cb661f` |
| `studio/core/generate.js` | `609288668894e98a62214e7eb8e679a4979b770589a09e41c4897eee5f534c6c` |
| `studio/core/gitleaks-rule.js` | `fcc240d4073aa811b56fc06a50d00789057d6b8667411c2d1cd502f2fbb72307` |
| `studio/core/gitleaks.js` | `70055ed0f0740f44067cd6bfd8fc59874a1253a31b9be445c5a3c60ea75d825d` |
| `studio/core/goregex.js` | `8dd2017971cad064b9df3724dcd71d8ba936957610f7051f48961c211ee53f45` |
| `studio/core/gotime.js` | `98a414c282433f2e95068d9945766af5d9cae0c752db4bd2b0476eaac1704f4d` |
| `studio/core/jsonpath.js` | `c271578590f9ed7f784ca9e33df56ecae79e9c030e09c59be20448c98f0706e6` |
| `studio/core/language.js` | `c095b52d949243394fceac4904b5ac1af4b96a70ba9b664601db451bd9be8bb6` |
| `studio/core/library.js` | `2b50cac6f925a2d2e350de717ff8c1353264c232c52dd9b47bb72232c8399085` |
| `studio/core/lint.js` | `d2a0f914dad1119ff509256a8b1f0b7c556246d8fe0458ae7eef60d8049de81a` |
| `studio/core/mapping.js` | `51d161684c04c643c6b1886dec8e70a1e46c9e4a6948b58c4453249f249f26a3` |
| `studio/core/normalize.js` | `356e59c2008265cd0e8a5cf249acacea3ac9fd0020c95b9a0389107b46d2eed6` |
| `studio/core/notes.js` | `b57b9c389dee754ae5a718f63c7be70eecb18741c147e8705f148bd22840aac9` |
| `studio/core/ql.js` | `397ccb7dd5b0430f689c46714ad0a3ed04473eccde24836a0f8140898229db75` |
| `studio/core/rules.js` | `f17b757a30258d22861a483180c877c637c446f281d091e19a1b7a678b42f09e` |
| `studio/core/scan.js` | `f3155bf692280767697b350622a93f12b87f5005933ed0ee1e2ef02887ab973c` |
| `studio/core/schema-data.js` | `93df033601c6b5dbbb6c5336a8d4aaddeb7ea579d52e00d7819d38f4b0c52b36` |
| `studio/core/schemas.js` | `1fc0819b461ed02622b5007b01bca0404a3fd140e63582b5a616d04e46b70127` |
| `studio/core/values.js` | `f5058b79b48ec07019b5fa4019acfc717c718e01643c8517c56354e0014f8f7e` |
| `studio/core/version.js` | `d3eb21f8bdcc4236e2e00a2a5386016cc222be8f09eb0b5b015dafcbce68b0bf` |
| `studio/core/zip.js` | `56075fe97db4328360f630f26247ed7d429d2581e0f5cf2f6e3c897896e42ce0` |
| `studio/app/plan.js` | `154f752cb49d1a59c70ce95e7b3d2dc86c7f93ba5fe1748cd6e4347b4956a7a8` |
| `LICENSE` | `5973c124f6234aec2c872b81b74b075fd97f5d3f9e883daae0faccd237305ac7` |
| `ATTRIBUTIONS.md` | `75da5ff88a536da15ed15d295a4fc32c987bccb61dd43c9da6a27de1c859246c` |
