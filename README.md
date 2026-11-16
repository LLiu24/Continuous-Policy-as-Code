# Continuous-Policy-as-Code

## Policy development setup

Install the Open Policy Agent (OPA) CLI on macOS with Homebrew:

```sh
brew install opa
opa version
```

Rego is OPA's policy language and is included in the OPA CLI; it does not need
to be installed separately. This workspace recommends the Open Policy Agent
extension for Rego editing support in VS Code.

## H1 pilot

See the [H1 pilot playbook](./playbook.md) for running the local OPA
policy checks against paired synthetic EOS/IOS-XE CLI examples and normalized
JSON inputs. The [validation plan](./VALIDATION_PLAN.md) describes the
implementation steps for H1, H2, and H3.
