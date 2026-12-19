---
id: DESIGN-0003
title: "Distinguish local staging from exfiltration in reports"
status: Implemented
author: Piranha
created: 2026-12-18
---

<!-- markdownlint-disable-file MD025 MD041 -->

# DESIGN-0003: Distinguish local staging from exfiltration in reports

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Overview](#overview)
- [Goals and Non-Goals](#goals-and-non-goals)
  - [Goals](#goals)
  - [Non-Goals](#non-goals)
- [Background](#background)
- [Detailed Design](#detailed-design)
- [API / Interface Changes](#api--interface-changes)
- [Data Model](#data-model)
- [Testing Strategy](#testing-strategy)
- [Migration / Rollout Plan](#migration--rollout-plan)
- [Open Questions](#open-questions)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:overview:start-->
## Overview

Classify local preparation separately from evidence used to answer whether data left a host.

<!--docz:overview:end-->

## Goals and Non-Goals

<!--docz:goals:start-->
### Goals

- Keep archive-only findings from producing an affirmative answer to question 10.

<!--docz:goals:end-->

<!--docz:non-goals:start-->
### Non-Goals

- Network baselining and transfer direction analysis are separate work.

<!--docz:non-goals:end-->

<!--docz:background:start-->
## Background

INV-0003 reproduced the failure with a single disk finding.

<!--docz:background:end-->

<!--docz:detailed-design:start-->
## Detailed Design

Remove T1560 and the archive, tar, encryption and loot keywords from the shared exfiltration category. Continue matching existing transfer terms and exfiltration techniques. Findings remain available in the investigation.

<!--docz:detailed-design:end-->

<!--docz:api-changes:start-->
## API / Interface Changes

Existing report entry points apply the revised category table.

<!--docz:api-changes:end-->

<!--docz:data-model:start-->
## Data Model

The classifier reads the existing finding title, description and technique.

<!--docz:data-model:end-->

<!--docz:testing:start-->
## Testing Strategy

Exercise the mandatory answers with an archive-only case and the existing confirmed transfer case.

<!--docz:testing:end-->

<!--docz:rollout:start-->
## Migration / Rollout Plan

Regenerate reports to apply the classifier to existing findings.

<!--docz:rollout:end-->

<!--docz:open-questions:start-->
## Open Questions

How should the reporter distinguish benign transfers and inbound copies from exfiltration?

<!--docz:open-questions:end-->

<!--docz:references:start-->
## References

INV-0003 and IMPL-0003.

<!--docz:references:end-->
