---
id: INV-0003
title: "Can local archive creation trigger an exfiltration answer"
status: Concluded
author: Piranha
created: 2026-12-18
---

<!-- markdownlint-disable-file MD025 MD041 -->

# INV-0003: Can local archive creation trigger an exfiltration answer

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Question](#question)
- [Hypothesis](#hypothesis)
- [Context](#context)
- [Approach](#approach)
- [Environment](#environment)
- [Findings](#findings)
- [Conclusion](#conclusion)
- [Recommendation](#recommendation)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:question:start-->
## Question

Can a confirmed finding about a local archive alone produce an affirmative answer to IR question 10?

<!--docz:question:end-->

<!--docz:hypothesis:start-->
## Hypothesis

The category table treats local preparation as a transfer indicator.

<!--docz:hypothesis:end-->

<!--docz:context:start-->
## Context

**Triggered by:** INV-0002 recorded an exfiltration false positive from network traffic. This investigation examines a separate reporting path.

<!--docz:context:end-->

<!--docz:approach:start-->
## Approach

Supply the reporter with one confirmed disk finding describing a locally encrypted archive tagged T1560.001. Inspect the generated compromise answers.

<!--docz:approach:end-->

<!--docz:environment:start-->
## Environment

| Component | Value |
| --- | --- |
| Source baseline | 7f40ffe |
| Harness | Offline reporter unit test |

<!--docz:environment:end-->

<!--docz:findings:start-->
## Findings

The new regression test failed against the original table. Both the technique and keywords independently qualify a finding for the exfiltration category.

<!--docz:findings:end-->

<!--docz:conclusion:start-->
## Conclusion

**Answer:** Yes. The reporter carried the confidence of the staging finding into its answer about transfer.

<!--docz:conclusion:end-->

<!--docz:recommendation:start-->
## Recommendation

Remove staging-only terms and T1560 from the exfiltration category and retain a positive transfer control.

<!--docz:recommendation:end-->

<!--docz:references:start-->
## References

`tests/unit/test_reporter.py` and `src/linuxir/agents/reporter.py`.

<!--docz:references:end-->
