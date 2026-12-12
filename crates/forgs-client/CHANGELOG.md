# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0](https://github.com/kaspar030/forgs/compare/forgs-client-v0.3.0...forgs-client-v0.4.0) - 2026-12-12

### Other

- cargo update before 0.4.0 (libsqlite3-sys 0.40, rustls 0.23.48, tokio 1.54, hyper 1.13, ...)
- team subjects, org fence, role sources, member-manager role without escalation, user search, /auth/teams; bump to 0.4.0
- Fix clippy::assert_is_empty (Rust 1.99): use assert_eq!/assert_ne! for emptiness checks
