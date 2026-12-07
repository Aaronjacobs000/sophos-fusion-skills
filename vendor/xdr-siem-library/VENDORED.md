# Vendored: Unofficial Sophos Fusion XDR and SIEM Library

- Upstream: https://github.com/Aaronjacobs000/sophos-xdr-siem-library
- Commit: 08d55a66fc9a50afa8e9af5cbb2d59bb4e09d74b
- Synced: 2026-12-07
- License: MIT, see `LICENSE` in this folder. `ATTRIBUTIONS.md` credits gitleaks (MIT) for `studio/core/gitleaks-rule.js` and `studio/core/gitleaks.js`, and says where `studio/core/schema-data.js` comes from.
- Files: every file in `studio/core`, and `studio/app/plan.js`, copied without changes. The scripts import them through `lib/xsl.mjs` only.
- Why vendored: the parsers and detection-rules skills run the library's emulator, schema data, rule query reader and parser generator offline, with no `npm install` and no download at run time.

To update, run `node tools/sync-library.mjs <library clone> --sha <commit on main>`, then `node --test` and `node tools/check-vendor.mjs`. CI checks every hash below, and a weekly job fails when the library's main branch differs.

| File | sha256 |
| --- | --- |
| `studio/core/auth0-log-types.js` | `efbd284c99c2cdcaa6d3e123a77ce40a1970c86cd0925c8815f4c99397e647d9` |
| `studio/core/detect.js` | `530b0a16475bcb2c53a48aa303b361c17e2e0e54ae485a758e314a49f5e399e4` |
| `studio/core/engine.js` | `fa2e84385f68a0d22bbfa66687237662dd24faa5bd378a82aa049cbf8d62717d` |
| `studio/core/formats.js` | `ef60544099537c4a7a019a5b846505e5db7fb66494960eac47286ebe4ded0399` |
| `studio/core/functions.js` | `ac39d8d9d90e5a253d993cdf1383c0dd697bff2c2477cc355cfca87a45cb661f` |
| `studio/core/generate.js` | `0833b2fe92c41ac7baed4fe7bdd29bda2bbb3e6408329b783da2e426a6f3fd86` |
| `studio/core/gitleaks-rule.js` | `fcc240d4073aa811b56fc06a50d00789057d6b8667411c2d1cd502f2fbb72307` |
| `studio/core/gitleaks.js` | `70055ed0f0740f44067cd6bfd8fc59874a1253a31b9be445c5a3c60ea75d825d` |
| `studio/core/goregex.js` | `8dd2017971cad064b9df3724dcd71d8ba936957610f7051f48961c211ee53f45` |
| `studio/core/gotime.js` | `98a414c282433f2e95068d9945766af5d9cae0c752db4bd2b0476eaac1704f4d` |
| `studio/core/jsonpath.js` | `c271578590f9ed7f784ca9e33df56ecae79e9c030e09c59be20448c98f0706e6` |
| `studio/core/language.js` | `111b189a9284fd62f8dbbe7e521c41e5803622080b563f6d16360e71e4030a70` |
| `studio/core/library.js` | `f9913e561dc5d1410c9bdbd30d7975884b7168df6794a9a0a6890724063a4ffb` |
| `studio/core/lint.js` | `98824285382bd95ee928212eb453b9a4e360bcc849d65d913267c81a12e64e21` |
| `studio/core/mapping.js` | `a3dbfcec561c60217c31a9e2b1d3139fd1694fce088129ccb7a27335648b1d68` |
| `studio/core/normalize.js` | `356e59c2008265cd0e8a5cf249acacea3ac9fd0020c95b9a0389107b46d2eed6` |
| `studio/core/notes.js` | `b57b9c389dee754ae5a718f63c7be70eecb18741c147e8705f148bd22840aac9` |
| `studio/core/ql.js` | `0e6b9db34fd3cb606450a9bef4fb28f798322fd45fba626391d1ca4bbb3cc044` |
| `studio/core/rules.js` | `f17b757a30258d22861a483180c877c637c446f281d091e19a1b7a678b42f09e` |
| `studio/core/scan.js` | `f3155bf692280767697b350622a93f12b87f5005933ed0ee1e2ef02887ab973c` |
| `studio/core/schema-data.js` | `93df033601c6b5dbbb6c5336a8d4aaddeb7ea579d52e00d7819d38f4b0c52b36` |
| `studio/core/schemas.js` | `4f3c958222e4311602e271942d2b50f6ae57463691500cff0e56a628ec7e9990` |
| `studio/core/values.js` | `f5058b79b48ec07019b5fa4019acfc717c718e01643c8517c56354e0014f8f7e` |
| `studio/core/version.js` | `d3eb21f8bdcc4236e2e00a2a5386016cc222be8f09eb0b5b015dafcbce68b0bf` |
| `studio/core/zip.js` | `56075fe97db4328360f630f26247ed7d429d2581e0f5cf2f6e3c897896e42ce0` |
| `studio/app/plan.js` | `154f752cb49d1a59c70ce95e7b3d2dc86c7f93ba5fe1748cd6e4347b4956a7a8` |
| `LICENSE` | `5973c124f6234aec2c872b81b74b075fd97f5d3f9e883daae0faccd237305ac7` |
| `ATTRIBUTIONS.md` | `75da5ff88a536da15ed15d295a4fc32c987bccb61dd43c9da6a27de1c859246c` |
