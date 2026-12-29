<!--
Keep this short, so that a person can read it in one minute. The title goes in the changelog. Say what
changes for a user of the library.

Delete any section that does not apply. Do not describe each file, list the tests, or say how you found
the problem. The diff and CI already show what changed.
-->

## Problem

<!-- What goes wrong or is not possible, and who it affects. Write one to three sentences. "Fixes #123" if there is an issue. -->

## Change

<!-- What the library does differently now. Give a reason only for a choice that a reviewer would question. If it changes a login or a logout, say which of these it affects: `Strategy`, `MultiSamlStrategy`, the Redirect binding, the POST binding, logouts that the SP starts, logouts that the IdP starts. -->

## Compatibility

<!-- Patch, minor, or major? What would an existing caller notice? -->

## SAML specification

<!-- The document, section, and link that this follows. Start from https://www.oasis-open.org/standard/saml/ -->

## Checklist

- [ ] A test fails without this change
- [ ] `README.md` covers any new or changed option or behavior
