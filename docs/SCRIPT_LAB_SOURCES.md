# Script Lab runtime sources

The Windows build embeds the runtime in `VampHunt.exe`. See the [build instructions](SCRIPT_LAB.md#building-the-runtime) and [file checksums](../scripts/lab/runtime.json). The [builder](../scripts/lab/build.py) lists the downloads and how VampHunt assembles the guest filesystem.

- [QEMU 11.2.0 source](https://gitlab.com/qemu-project/qemu/-/tree/v11.2.0) and [Windows distribution](https://qemu.weilnetz.de/w64/). The runtime includes the distribution's `COPYING` and `COPYING.LIB`. The [file list](../scripts/lab/dll.txt) identifies the Windows executable and libraries.
- [PowerShell 7.7.1 source](https://github.com/PowerShell/PowerShell/tree/v7.7.1). The guest keeps `LICENSE.txt` and `ThirdPartyNotices.txt` in `/opt/pwsh`.
- [Alpine Linux 3.25.1](https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/) and [package downloads and checksums](../scripts/lab/apk.json). The guest uses the kernel and FUSE module from `linux-virt`.

## Alpine build inputs

The table includes the base filesystem packages and the packages used to assemble the guest. Each link points to the build instructions, patches and upstream source references for the recorded Alpine commit. Some package files are omitted from the guest.

| Package | Version | License in package metadata | Source and build instructions |
| --- | --- | --- | --- |
| acl-libs | 2.3.2-r1 | LGPL-2.1-or-later AND GPL-2.0-or-later | [acl](https://gitlab.alpinelinux.org/alpine/aports/-/tree/8bac74716d06c84627ab02d101fd9d2bafd0a34c/main/acl) |
| alpine-baselayout | 3.8.0-r0 | GPL-2.0-only | [alpine-baselayout](https://gitlab.alpinelinux.org/alpine/aports/-/tree/5b1304f9d08f9bd7f8780f7d0cf47f99518b6a65/main/alpine-baselayout) |
| alpine-baselayout-data | 3.8.0-r0 | GPL-2.0-only | [alpine-baselayout](https://gitlab.alpinelinux.org/alpine/aports/-/tree/5b1304f9d08f9bd7f8780f7d0cf47f99518b6a65/main/alpine-baselayout) |
| alpine-keys | 2.6-r0 | MIT | [alpine-keys](https://gitlab.alpinelinux.org/alpine/aports/-/tree/b9f23becced4d7b3ccc0fa0f28530243ccd314a0/main/alpine-keys) |
| alpine-release | 3.25.1-r0 | MIT | [alpine-base](https://gitlab.alpinelinux.org/alpine/aports/-/tree/23591324c1a3658d08c79dbf8ddda4dec89627a4/main/alpine-base) |
| apk-tools | 3.0.12-r0 | GPL-2.0-only | [apk-tools](https://gitlab.alpinelinux.org/alpine/aports/-/tree/74d7fe0883904788d06129b5afcdb6fc6e7a33ea/main/apk-tools) |
| bash | 5.3.9-r2 | GPL-3.0-or-later | [bash](https://gitlab.alpinelinux.org/alpine/aports/-/tree/052899da729dfcd14a202ddd63e5d5cc5e2fb533/main/bash) |
| busybox | 1.38.0-r13 | GPL-2.0-only | [busybox](https://gitlab.alpinelinux.org/alpine/aports/-/tree/4d62dac8d4f41291a4424ce7bc29773a53d72336/main/busybox) |
| busybox-binsh | 1.38.0-r13 | GPL-2.0-only | [busybox](https://gitlab.alpinelinux.org/alpine/aports/-/tree/4d62dac8d4f41291a4424ce7bc29773a53d72336/main/busybox) |
| ca-certificates-bundle | 20261020-r0 | MPL-2.0 AND MIT | [ca-certificates](https://gitlab.alpinelinux.org/alpine/aports/-/tree/1c5642bff0a86736a8ae3a78f13977867add64ff/main/ca-certificates) |
| coreutils | 9.11-r3 | GPL-3.0-or-later | [coreutils](https://gitlab.alpinelinux.org/alpine/aports/-/tree/82170bb6a1bb5cf91838889b7ccb86de857692f6/main/coreutils) |
| coreutils-env | 9.11-r3 | GPL-3.0-or-later | [coreutils](https://gitlab.alpinelinux.org/alpine/aports/-/tree/82170bb6a1bb5cf91838889b7ccb86de857692f6/main/coreutils) |
| coreutils-fmt | 9.11-r3 | GPL-3.0-or-later | [coreutils](https://gitlab.alpinelinux.org/alpine/aports/-/tree/82170bb6a1bb5cf91838889b7ccb86de857692f6/main/coreutils) |
| coreutils-sha512sum | 9.11-r3 | GPL-3.0-or-later | [coreutils](https://gitlab.alpinelinux.org/alpine/aports/-/tree/82170bb6a1bb5cf91838889b7ccb86de857692f6/main/coreutils) |
| file | 5.48-r0 | BSD-2-Clause | [file](https://gitlab.alpinelinux.org/alpine/aports/-/tree/34a8c432746095fabf79908e406045a9448a244d/main/file) |
| findutils | 4.11.0-r2 | GPL-3.0-or-later | [findutils](https://gitlab.alpinelinux.org/alpine/aports/-/tree/8e6e18f4a5053a3c4ca289a126fe383d3c781c60/main/findutils) |
| gawk | 5.3.2-r2 | GPL-3.0-or-later | [gawk](https://gitlab.alpinelinux.org/alpine/aports/-/tree/730f2f5bdc97be98b2beee33f55134c622e6189c/main/gawk) |
| grep | 3.12-r0 | GPL-3.0-or-later | [grep](https://gitlab.alpinelinux.org/alpine/aports/-/tree/4cbb86a7e5760f0f92903377ef35da450df3e1e6/main/grep) |
| hivex | 1.3.25-r0 | LGPL-2.1 | [hivex](https://gitlab.alpinelinux.org/alpine/aports/-/tree/aa198267baece07052a7fca251332c4d8b111d37/community/hivex) |
| icu-data-en | 78.3-r0 | ICU | [icu](https://gitlab.alpinelinux.org/alpine/aports/-/tree/272562d96b1c5b44645b90b79985b1e9530fa1e3/main/icu) |
| icu-libs | 78.3-r0 | ICU | [icu](https://gitlab.alpinelinux.org/alpine/aports/-/tree/272562d96b1c5b44645b90b79985b1e9530fa1e3/main/icu) |
| jq | 1.8.2-r0 | MIT | [jq](https://gitlab.alpinelinux.org/alpine/aports/-/tree/62e45d02acc00bafe5cd6aab95284a6be879c8e0/main/jq) |
| json-c | 0.19-r1 | MIT | [json-c](https://gitlab.alpinelinux.org/alpine/aports/-/tree/1db62b9c8587ddc66a5d404ebc4ddb139f161416/main/json-c) |
| keyutils-libs | 1.6.3-r4 | GPL-2.0-or-later AND LGPL-2.0-or-later | [keyutils](https://gitlab.alpinelinux.org/alpine/aports/-/tree/8bac74716d06c84627ab02d101fd9d2bafd0a34c/main/keyutils) |
| krb5-conf | 1.0-r2 | MIT | [krb5-conf](https://gitlab.alpinelinux.org/alpine/aports/-/tree/1e61e67f5ea9737205367af45a06991fb26075b0/main/krb5-conf) |
| krb5-libs | 1.22.5-r0 | MIT | [krb5](https://gitlab.alpinelinux.org/alpine/aports/-/tree/e3d2f63c085ac86c72f0f80c87e133f0145a768b/main/krb5) |
| libapk | 3.0.12-r0 | GPL-2.0-only | [apk-tools](https://gitlab.alpinelinux.org/alpine/aports/-/tree/74d7fe0883904788d06129b5afcdb6fc6e7a33ea/main/apk-tools) |
| libattr | 2.5.2-r2 | LGPL-2.1-or-later | [attr](https://gitlab.alpinelinux.org/alpine/aports/-/tree/40760f1909b662e8b9065217452a1782bad3dab1/main/attr) |
| libblkid | 2.42.4-r3 | LGPL-2.1-or-later | [util-linux](https://gitlab.alpinelinux.org/alpine/aports/-/tree/087ea48145e24307010ba91f403c5ff8f402568c/main/util-linux) |
| libbz2 | 1.0.8-r6 | bzip2-1.0.6 | [bzip2](https://gitlab.alpinelinux.org/alpine/aports/-/tree/33283848034c9885d984c8e8697c645c57324938/main/bzip2) |
| libcap-ng | 0.9.6-r0 | GPL-2.0-or-later AND LGPL-2.1-or-later | [libcap-ng](https://gitlab.alpinelinux.org/alpine/aports/-/tree/2cb8a6d57bd7fccea2f4f3c1d07525db10830122/main/libcap-ng) |
| libcap2 | 2.78-r1 | BSD-3-Clause OR GPL-2.0-only | [libcap](https://gitlab.alpinelinux.org/alpine/aports/-/tree/7daca2f1f7480ef116712b7763095bc5b2937838/main/libcap) |
| libcom_err | 1.47.4-r0 | GPL-2.0-or-later AND LGPL-2.0-or-later AND BSD-3-Clause AND MIT | [e2fsprogs](https://gitlab.alpinelinux.org/alpine/aports/-/tree/8683a6972cb245fbbdb535dad6435a9930bb9374/main/e2fsprogs) |
| libcrypto3 | 3.5.10-r0 | Apache-2.0 | [openssl](https://gitlab.alpinelinux.org/alpine/aports/-/tree/50ad5d792191f346db948d0ca6614c561e3d3b4b/main/openssl) |
| libeconf | 0.8.8-r0 | MIT | [libeconf](https://gitlab.alpinelinux.org/alpine/aports/-/tree/5eca3b0c3affd6256661bd6c5e1ba83e705b4f9a/main/libeconf) |
| libexpat | 2.11.0-r0 | MIT | [expat](https://gitlab.alpinelinux.org/alpine/aports/-/tree/17a850105cb64f89503b8f0735b3330a65830387/main/expat) |
| libffi | 3.8.3-r0 | MIT | [libffi](https://gitlab.alpinelinux.org/alpine/aports/-/tree/d99c3fd8c7f7a57b42ca1d1dca5638879aac924c/main/libffi) |
| libgcc | 15.2.0-r9 | GPL-2.0-or-later AND LGPL-2.1-or-later | [gcc](https://gitlab.alpinelinux.org/alpine/aports/-/tree/21530a8b7b00b34c648a6b3744d461f32203a885/main/gcc) |
| libintl | 1.0-r0 | LGPL-2.1-or-later | [gettext](https://gitlab.alpinelinux.org/alpine/aports/-/tree/a0b12dbf67fb047e79a1b76c6dfe6f2904d0d391/main/gettext) |
| libmagic | 5.48-r0 | BSD-2-Clause | [file](https://gitlab.alpinelinux.org/alpine/aports/-/tree/34a8c432746095fabf79908e406045a9448a244d/main/file) |
| libncursesw | 6.6_p20261114-r0 | X11 | [ncurses](https://gitlab.alpinelinux.org/alpine/aports/-/tree/ab3642382454a22a21319ef99ee271d18233b069/main/ncurses) |
| libpanelw | 6.6_p20261114-r0 | X11 | [ncurses](https://gitlab.alpinelinux.org/alpine/aports/-/tree/ab3642382454a22a21319ef99ee271d18233b069/main/ncurses) |
| libplist | 2.7.0-r1 | GPL-2.0-or-later AND LGPL-2.1-or-later | [libplist](https://gitlab.alpinelinux.org/alpine/aports/-/tree/72946efb83c838351806fc2ff8f08e4b958a8a02/community/libplist) |
| libplist-util | 2.7.0-r1 | GPL-2.0-or-later AND LGPL-2.1-or-later | [libplist](https://gitlab.alpinelinux.org/alpine/aports/-/tree/72946efb83c838351806fc2ff8f08e4b958a8a02/community/libplist) |
| libssl3 | 3.5.10-r0 | Apache-2.0 | [openssl](https://gitlab.alpinelinux.org/alpine/aports/-/tree/50ad5d792191f346db948d0ca6614c561e3d3b4b/main/openssl) |
| libstdc++ | 15.2.0-r9 | GPL-2.0-or-later AND LGPL-2.1-or-later | [gcc](https://gitlab.alpinelinux.org/alpine/aports/-/tree/21530a8b7b00b34c648a6b3744d461f32203a885/main/gcc) |
| libuuid | 2.42.4-r3 | BSD-3-Clause | [util-linux](https://gitlab.alpinelinux.org/alpine/aports/-/tree/087ea48145e24307010ba91f403c5ff8f402568c/main/util-linux) |
| libverto | 0.3.2-r2 | MIT | [libverto](https://gitlab.alpinelinux.org/alpine/aports/-/tree/84a227baf001b6e0208e3352b294e4d7a40e93de/main/libverto) |
| libxml2 | 2.13.9-r5 | MIT | [libxml2](https://gitlab.alpinelinux.org/alpine/aports/-/tree/28cefc597a1524f6bfd57ad73c234ce901f09834/main/libxml2) |
| linux-virt | 7.3.11-r0 | GPL-2.0-only | [linux-lts](https://gitlab.alpinelinux.org/alpine/aports/-/tree/c1bda537b33a8f4793b144f6ddb699f91b7ce373/main/linux-lts) |
| mpdecimal | 4.0.1-r0 | BSD-2-Clause | [mpdecimal](https://gitlab.alpinelinux.org/alpine/aports/-/tree/c0519b85456e9b838e3142e1d233aab0b433b476/main/mpdecimal) |
| musl | 1.2.6-r7 | MIT | [musl](https://gitlab.alpinelinux.org/alpine/aports/-/tree/68e3a21a1aa6cc7d2b493f6dcf2e3489d85bccac/main/musl) |
| musl-utils | 1.2.6-r7 | MIT AND BSD-2-Clause AND GPL-2.0-or-later | [musl](https://gitlab.alpinelinux.org/alpine/aports/-/tree/68e3a21a1aa6cc7d2b493f6dcf2e3489d85bccac/main/musl) |
| ncurses-terminfo-base | 6.6_p20261114-r0 | X11 | [ncurses](https://gitlab.alpinelinux.org/alpine/aports/-/tree/ab3642382454a22a21319ef99ee271d18233b069/main/ncurses) |
| oniguruma | 6.9.10-r0 | BSD-2-Clause | [oniguruma](https://gitlab.alpinelinux.org/alpine/aports/-/tree/31082e89063dfb6b02af0b38c46af803a118137a/main/oniguruma) |
| pcre2 | 10.49-r0 | BSD-3-Clause | [pcre2](https://gitlab.alpinelinux.org/alpine/aports/-/tree/da48785f59e5dda94cfe8e5017f13499dbde6e8d/main/pcre2) |
| py3-evtx | 0.8.0-r2 | Apache-2.0 | [py3-evtx](https://gitlab.alpinelinux.org/alpine/aports/-/tree/8a76156d829786ad0aaf12de87d7d7484240f871/community/py3-evtx) |
| py3-hexdump | 3.3-r3 | PublicDomain | [py3-hexdump](https://gitlab.alpinelinux.org/alpine/aports/-/tree/9b1911d8a2a0ecc240660f1e812d8c0e7fb87de0/community/py3-hexdump) |
| py3-hivex | 1.3.25-r0 | LGPL-2.1 | [hivex](https://gitlab.alpinelinux.org/alpine/aports/-/tree/aa198267baece07052a7fca251332c4d8b111d37/community/hivex) |
| python3 | 3.14.11-r0 | PSF-2.0 | [python3](https://gitlab.alpinelinux.org/alpine/aports/-/tree/30e4c1c626052d2b05c8db4e5f6b56cb00a5bcd3/main/python3) |
| readline | 8.3.3-r1 | GPL-3.0-or-later | [readline](https://gitlab.alpinelinux.org/alpine/aports/-/tree/a854c03acdac188901fb012f7acbee70a36e8041/main/readline) |
| ripgrep | 16.0.0-r0 | MIT OR Unlicense | [ripgrep](https://gitlab.alpinelinux.org/alpine/aports/-/tree/9f21758db612b50856b9ce3feb2d106dda4db116/community/ripgrep) |
| scanelf | 1.3.11-r0 | GPL-2.0-only | [pax-utils](https://gitlab.alpinelinux.org/alpine/aports/-/tree/b52be3442ea62ff9338745ccac4792fd4c57ab46/main/pax-utils) |
| sed | 4.10-r0 | GPL-3.0-or-later | [sed](https://gitlab.alpinelinux.org/alpine/aports/-/tree/b1d5c5891f863c547df01445868b7fbce57ddb23/main/sed) |
| setpriv | 2.42.4-r3 | GPL-2.0-or-later | [util-linux](https://gitlab.alpinelinux.org/alpine/aports/-/tree/087ea48145e24307010ba91f403c5ff8f402568c/main/util-linux) |
| skalibs-libs | 2.16.0.0-r0 | ISC | [skalibs](https://gitlab.alpinelinux.org/alpine/aports/-/tree/b37afefa12a610b37018c8e62e5f52bd57951932/main/skalibs) |
| sqlite | 3.54.1-r1 | blessing | [sqlite](https://gitlab.alpinelinux.org/alpine/aports/-/tree/ddb607fc6a9760030870a64faf14e207f5aa8b4c/main/sqlite) |
| sqlite-libs | 3.54.1-r1 | blessing | [sqlite](https://gitlab.alpinelinux.org/alpine/aports/-/tree/ddb607fc6a9760030870a64faf14e207f5aa8b4c/main/sqlite) |
| ssl_client | 1.38.0-r9 | GPL-2.0-only | [busybox](https://gitlab.alpinelinux.org/alpine/aports/-/tree/670c4c332e98ff2e88db95867c088c82161d1cf5/main/busybox) |
| tzdata | 2026f-r0 | Public-Domain | [tzdata](https://gitlab.alpinelinux.org/alpine/aports/-/tree/99b2eee03e7395355bbab078555618a88b3c47b9/main/tzdata) |
| userspace-rcu | 0.15.3-r0 | LGPL-2.1-or-later | [userspace-rcu](https://gitlab.alpinelinux.org/alpine/aports/-/tree/e7494294eddc019bc834a79e1eedeca35de22733/main/userspace-rcu) |
| utmps-libs | 0.1.3.4-r1 | ISC | [utmps](https://gitlab.alpinelinux.org/alpine/aports/-/tree/70e2e5769c11eff1784e7dc16be166c23f0c13e2/main/utmps) |
| xz-libs | 5.8.5-r0 | GPL-2.0-or-later AND 0BSD AND Public-Domain AND LGPL-2.1-or-later | [xz](https://gitlab.alpinelinux.org/alpine/aports/-/tree/9d880e4d52b41141cc81ecd3e4ad39d7eb607923/main/xz) |
| zlib | 1.4-r0 | Zlib | [zlib](https://gitlab.alpinelinux.org/alpine/aports/-/tree/b2950bb0ed4be3c96c018350a4d1848316bf211c/main/zlib) |
| zsh | 5.9.2-r0 | MIT-Modern-Variant AND GPL-2.0-only | [zsh](https://gitlab.alpinelinux.org/alpine/aports/-/tree/042df21ba3e64f45187608f86f8aa83ef6db92d0/main/zsh) |
| zstd-libs | 1.6.0-r1 | BSD-3-Clause OR GPL-2.0-or-later | [zstd](https://gitlab.alpinelinux.org/alpine/aports/-/tree/feb6f46f38c5a25cb9b9cebb594733e9edea6be1/main/zstd) |
