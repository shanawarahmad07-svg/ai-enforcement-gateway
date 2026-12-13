// AI Enforcement Gateway - send_email authorization policy.
//
// This file is evaluated by the real Cedar engine (cedar-wasm). There is no
// permit by default: an action is allowed only when a `permit` below matches.
// The permission value is taken from the signed, gateway-verified permission
// record, never from the agent's request body.

permit (
  principal is Aeg::Agent,
  action == Aeg::Action::"send_email",
  resource is Aeg::Email
)
when {
  context.permission == "send_allowed" &&
  context.action == "send_email"
};
