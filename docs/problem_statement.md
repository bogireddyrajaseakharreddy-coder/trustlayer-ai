# Problem statement

**Who has the problem.** Teams adding AI agents to business workflows such as customer support, CRM and operations,
where an agent can call tools that read customer data, send messages, or change records.

**What risk occurs.** Tool access turns a model mistake or a malicious prompt into a real action: reading data the
agent should not see, emailing confidential information outside the company, or performing a high-impact action
(refund, deletion) with no human in the loop. Afterwards it is often impossible to say who asked for what, and why it was allowed.

**How TrustLayer reduces it.** Every proposed tool call goes through one gateway that:

1. checks whether this agent may perform this action on this resource (default deny),
2. scores the risk with visible reasons and flags sensitive data,
3. holds risky actions for a human reviewer, re-checking policy before execution,
4. records an audit trail of request → rule → decision → reviewer → result.

**What v1 will do:** one demo agent, a handful of tools on synthetic data, JSON policies, approvals, an audit dashboard,
and a Salesforce Developer-org integration.

**What v1 will not do:** train a model, claim to stop all prompt injection or data leaks, connect to employer or client
systems, or use real customer data.
