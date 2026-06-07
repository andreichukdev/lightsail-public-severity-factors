# Lightsail Public Instance: Severity Factors

A small, customer-focused enrichment for the Prowler check
`lightsail_instance_public` (base severity HIGH). It turns a flat
"everything public is HIGH" into a realistic, explainable per-resource priority,
using only read-only AWS signals.

## What is here

```
.
├── SF_DESIGN.md          Design of the Severity Factors (the main document)
├── validator/            POC validator (Python, read-only boto3)
│   ├── factors.py        Each Severity Factor as a pure, testable function
│   ├── severity.py       Severity ladder and clamp logic
│   ├── validator.py      CLI: fetch context, apply factors, print final severity
│   ├── test_factors.py   Self-running unit tests
│   ├── requirements.txt
│   ├── sample_input.json     Real-mode input (list of resources)
│   ├── mock_instances.json   Offline fixtures (get_instance shaped)
│   └── sample_output.json    Output produced from the fixtures
└── terraform/            Optional: deploys 4 instances that exercise the logic
    ├── main.tf
    ├── variables.tf
    ├── outputs.tf
    └── README.md
```

## Quick start (no AWS needed)

```bash
cd validator
python3 validator.py --mock --input mock_instances.json --with-age
python3 test_factors.py
```

The mock fixtures cover four cases that resolve to CRITICAL, HIGH, MEDIUM and LOW.
Mock mode and the tests need only Python 3: boto3 is imported lazily and is
required only for real AWS calls.

## Against real infrastructure

Real mode needs boto3, so set up the environment first:

```bash
cd validator
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

Then see `terraform/README.md`: `terraform apply` creates the four instances, and
the same validator runs without `--mock`. This runs in your own AWS account (a few
cents on the cheapest Lightsail bundle). Always `terraform destroy` when finished.

## Design summary

- Base severity HIGH. Factors apply integer deltas; the sum is clamped onto the
  ladder INFO..CRITICAL, floored at LOW (a confirmed public exposure is
  de-prioritized but never hidden) and capped at CRITICAL.
- Four core factors plus one optional: port sensitivity, source scope on
  sensitive ports, instance state, workload sensitivity (tags), and exposure age.
- Every factor carries customer-facing evidence (a concrete AWS field), so the
  output explains why a finding was raised or lowered.
- Full rationale, deltas and worked examples are in `SF_DESIGN.md`.

## Decisions and priorities (given the time box)

- Prioritised the design document and the validator (the core of the task), then
  the Terraform setup.
- Factors never restate the base FAIL condition; each adds independent context.
- Read-only throughout: the validator only calls `Get*` APIs; only Terraform
  creates or destroys, and only within Lightsail (see the suggested IAM policy in
  `SF_DESIGN.md`).
- The validator imports boto3 lazily, so mock mode runs and is testable with no
  AWS account or credentials.

## With more time

- Wire SF5 to `cloudtrail:LookupEvents` for the true public-exposure timestamp
  instead of the `createdAt` proxy.
- Add account-wide discovery (paginate `GetInstances`) instead of an input list.
- Extend the same factor model to other CSPM checks (security groups, ELBs).