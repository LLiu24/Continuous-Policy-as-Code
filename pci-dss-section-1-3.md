# PCI DSS v4.0.1 - Section 1.3

## Requirement 1: Install and Maintain Network Security Controls
### 1.3 Network access to and from the cardholder data environment is restricted.

---

### 1.3.1 Inbound Traffic Restriction

#### Defined Approach Requirements
**1.3.1** Inbound traffic to the CDE is restricted as follows:
* To only traffic that is necessary.
* All other traffic is specifically denied.

#### Defined Approach Testing Procedures
* **1.3.1.a** Examine configuration standards for NSCs to verify that they define restricting inbound traffic to the CDE is in accordance with all elements specified in this requirement.
* **1.3.1.b** Examine configurations of NSCs to verify that inbound traffic to the CDE is restricted in accordance with all elements specified in this requirement.

#### Customized Approach Objective
Unauthorized traffic cannot enter the CDE.

#### Guidance
* **Purpose**: This requirement aims to prevent malicious individuals from accessing the entity’s network via unauthorized IP addresses or from using services, protocols, or ports in an unauthorized manner.
* **Good Practice**: All traffic inbound to the CDE, regardless of where it originates, should be evaluated to ensure it follows established, authorized rules. Connections should be inspected to ensure traffic is restricted to only authorized communications—for example, by restricting source/destination addresses and ports, and blocking of content.
* **Examples**: Implementing a rule that denies all inbound and outbound traffic that is not specifically needed—for example, by using an explicit “deny all” or implicit deny after allow statement—helps to prevent inadvertent holes that would allow unintended and potentially harmful traffic.

#### H1 pilot application

The H1 pilot targets Requirement 1.3.1 only. Its normalized input represents
the CDE inbound default action, specific permitted flows, and corresponding
approval records. The Rego policy checks that each permit exactly matches a
specific approved flow and that the default action is deny. Approval records
and their business purposes are trusted inputs; the policy does not determine
whether a flow is actually necessary. Synthetic EOS and IOS-XE CLI excerpts
are paired with hand-authored JSON; no CLI parser or device validation is part
of this pilot. See [the H1 playbook](./playbook.md) and
[the validation plan](./VALIDATION_PLAN.md) for scope and limitations.
