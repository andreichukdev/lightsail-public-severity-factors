# Terraform test setup

Deploys four Lightsail instances, each a deliberate test case for the Severity
Factors, so the validator's real-mode output can be compared against the design.

| Instance | Configuration | Expected final severity |
|---|---|---|
| `crit-ssh-prod` | SSH 22 open to world (v4+v6), prod | **CRITICAL** |
| `web-prod` | only 80/443 to world, prod | **HIGH** |
| `scoped-ssh-dev` | SSH 22 to office CIDR, 443 to world, dev | **MEDIUM** |
| `stopped-web-dev` | stopped, only 443, dev | **LOW** |

## Prerequisites
- Your own AWS account, with credentials configured via `aws configure`, in a
  region where Lightsail is available (default here: eu-north-1).
- Terraform >= 1.5.
- Permissions: Terraform manages Lightsail (e.g. `lightsail:*`); the validator
  needs only read-only access (`lightsail:Get*`, plus `cloudtrail:LookupEvents`
  for the optional exposure-age factor). A suggested read-only IAM policy is in
  ../SF_DESIGN.md.

## Deploy
```bash
cd terraform
terraform init
terraform plan
terraform apply       # type "yes"
```

## Stop the LOW-case instance
Lightsail has no "stopped" attribute in Terraform, so stop it once after apply
(this is what makes the SF3 `instance_stopped` factor fire):
```bash
aws lightsail stop-instance --instance-name stopped-web-dev --region eu-north-1
```

## Run the validator against the real instances
```bash
# generate the input from Terraform outputs
terraform output -raw validator_input > ../validator/sample_input.json

cd ../validator
python3 -m pip install -r requirements.txt
python3 validator.py --input sample_input.json --with-age
```
The real output should match `sample_output.json` (which was produced from the
equivalent mock fixtures).

## Tear down (do this when finished)
```bash
cd ../terraform
terraform destroy    # type "yes"
```

## Notes
- Cheapest bundle (`nano_3_0` in eu-north-1; bundle IDs are region-specific).
  A few cents for an hour. Always `destroy` after.
- If `apply` complains about blueprint/bundle availability in your region:
  `aws lightsail get-blueprints` and `aws lightsail get-bundles` list valid IDs.
- Everything the validator does is read-only; only Terraform creates/destroys,
  and only within Lightsail.