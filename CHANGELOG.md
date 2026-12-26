# Changelog

## [0.2.0](https://github.com/fdkevin0/gofile-dl-rs/compare/v0.1.1...v0.2.0) (2026-12-26)


### Features

* allow supplying password on passwordRequired and show dest dir on task cards ([#7](https://github.com/fdkevin0/gofile-dl-rs/issues/7)) ([5d2d97c](https://github.com/fdkevin0/gofile-dl-rs/commit/5d2d97c17664a3727ae71cd22ca8200e04b85317))
* **downloader:** skip existing local files matching remote MD5 ([#15](https://github.com/fdkevin0/gofile-dl-rs/issues/15)) ([a7b5322](https://github.com/fdkevin0/gofile-dl-rs/commit/a7b5322b5c4c3cca95345ace18c98d1eb9b2584a))
* **web:** support downloading multiple GoFile URLs one per line ([#13](https://github.com/fdkevin0/gofile-dl-rs/issues/13)) ([36a93b2](https://github.com/fdkevin0/gofile-dl-rs/commit/36a93b216903694c13ca3360f2037e9a28cd9f1b))

## [0.1.1](https://github.com/fdkevin0/gofile-dl-rs/compare/v0.1.0...v0.1.1) (2026-11-19)


### Features

* **web:** add one-click clear completed tasks action ([#5](https://github.com/fdkevin0/gofile-dl-rs/issues/5)) ([54844aa](https://github.com/fdkevin0/gofile-dl-rs/commit/54844aa8a53d0e8cd8783c1098ad5b973112a990))
* **web:** add task retry button and CONFIG_DIR task persistence ([#1](https://github.com/fdkevin0/gofile-dl-rs/issues/1)) ([9e7afa0](https://github.com/fdkevin0/gofile-dl-rs/commit/9e7afa0dabf7b8760badb5a4da1d08e8f7b1cd7a))


### Miscellaneous Chores

* clean up legacy shims, hardcoded defaults, anti-pattern tests, and target v0.1.1 ([#6](https://github.com/fdkevin0/gofile-dl-rs/issues/6)) ([2d09001](https://github.com/fdkevin0/gofile-dl-rs/commit/2d0900132ca866310df032efbb557dd93cba4be0))

## [0.1.0](https://github.com/fdkevin0/gofile-dl-rs/releases/tag/v0.1.0) (2026-11-16)

### Features

- Initial 100% Safe Rust (`#![forbid(unsafe_code)]`) release of `gofile-dl` CLI and Web Downloader, ported from `martadams89/gofile-dl` (`v1.8.3`) with full protocol and feature parity.
