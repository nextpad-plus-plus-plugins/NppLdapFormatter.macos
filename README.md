# LDAP Formatter for Nextpad++ (macOS)

Validate and format LDAP search filters (RFC 4515) as readable multi-line
expressions or compact single-line ones. macOS port of
[ignaciojulio/npp-ldap-formatter](https://github.com/ignaciojulio/npp-ldap-formatter) v1.0.0 (MIT).

## Using it

Select a filter, or select nothing to format the whole document (which must
then hold a single filter), and choose:

- **Plugins > LDAP Formatter > Format LDAP (Pretty)** — two-space indent, one
  filter per line, using the document's line endings.
- **Plugins > LDAP Formatter > Format LDAP (Compact)** — one line.

```
(&(objectClass=person)(|(cn=Ana)(cn=Luis)))
```

becomes

```
(&
  (objectClass=person)
  (|
    (cn=Ana)
    (cn=Luis)
  )
)
```

An invalid filter is reported and the text is left untouched. A format is one
undo step; undo and redo bring back the selection of that moment. No server is
contacted. No default shortcuts (assign them in the Shortcut Mapper).

## How it works

`include/`, `src/LdapParser.cpp` and `src/CoreBudget.cpp` are the upstream
core, unmodified; `tests/LdapParserTests.cpp` is the upstream test suite,
also unmodified. `src/NppLdapFormatter.mm` replaces the Windows plumbing: the
core formats a 3.4 MB filter in about 25 ms, so it runs synchronously and the
worker thread and change tracking of the Windows build are not needed.
Messages are in English (upstream: Spanish).

## Build and test

```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build
./build/ldap_parser_tests      # upstream core conformance suite
cmake --install build          # ~/Library/Application Support/Nextpad++/plugins/NppLdapFormatter
```

## Licence

MIT (see LICENSE), © 2026 Ignacio Julio.
