export const title = "Zalo E2EE Signal Double Ratchet and X3DH Session Safety";

export const colors = {
  Bootstrap: "blue",
  Established: "teal",
  Broken: "pink",
};

export const state = (v) => {
  const broken = [];
  if (v.unauthStateMutated) broken.push("mutated");
  if (v.benignDeliveryFailed) broken.push("benign-fail");
  if (v.postForgedDeliveryFailed) broken.push("post-forged-fail");
  if (v.preKeyReplayAccepted) broken.push("prekey-replay");
  if (v.signalReplayAccepted) broken.push("signal-replay");

  if (broken.length > 0) {
    const key = broken.join("+");
    if (key === "mutated" && v.aliceTotalSent > 0) {
      return "Mutated session sent Signal message";
    }
    const labels = {
      "mutated": "Session mutated by bad-MAC packet",
      "benign-fail": "2nd PreKey message rejected (OPK spent)",
      "mutated+post-forged-fail": "Forged packet broke authentic delivery",
      "prekey-replay": "PreKey replay accepted",
      "signal-replay": "Signal replay accepted",
    };
    return labels[key] || `Broken (${key})`;
  }

  if (!v.bobHasSession) {
    if (v.aliceTotalSent === 0) {
      return v.useOpk ? "Ready (with OPK)" : "Ready (no OPK)";
    }
    return v.useOpk
      ? `PreKey sent x${v.aliceTotalSent} (with OPK)`
      : `PreKey sent x${v.aliceTotalSent} (no OPK)`;
  }
  if (v.alicePeerDhGen > 0) {
    return "Bidirectional ratchet active";
  }
  if (v.bobSendIdx > 0) {
    return "Bob replied, awaiting Alice";
  }
  return v.useOpk ? "Bob session active (OPK spent)" : "Bob session active (no OPK)";
};

export const group = (v) => {
  if (
    v.unauthStateMutated ||
    v.benignDeliveryFailed ||
    v.postForgedDeliveryFailed ||
    v.preKeyReplayAccepted ||
    v.signalReplayAccepted
  ) {
    return "Broken";
  }
  return v.bobHasSession ? "Established" : "Bootstrap";
};

export const step = (action, from, to) => {
  switch (action) {
    case "AliceSend":
      return from.alicePendingPreKey
        ? "Alice sends PreKey message"
        : "Alice sends Signal message";
    case "AliceReinitSession":
      return "Alice starts a fresh X3DH session";
    case "BobSend":
      return "Bob sends reply";
    case "BobRecvPreKey":
      if (to.preKeyReplayAccepted && !from.preKeyReplayAccepted) {
        return "Bob replays PreKey message";
      }
      if (to.benignDeliveryFailed && !from.benignDeliveryFailed) {
        return "Bob receives 2nd PreKey message [OPK spent]";
      }
      return "Bob decrypts PreKey message";
    case "BobRecvSignal":
      if (to.postForgedDeliveryFailed && !from.postForgedDeliveryFailed) {
        return "Bob rejects authentic Signal message";
      }
      if (to.signalReplayAccepted && !from.signalReplayAccepted) {
        return "Bob replays Signal message";
      }
      return "Bob decrypts Signal message";
    case "AliceRecvSignal":
      if (to.postForgedDeliveryFailed && !from.postForgedDeliveryFailed) {
        return "Alice rejects Bob's reply [poisoned ratchet]";
      }
      if (to.signalReplayAccepted && !from.signalReplayAccepted) {
        return "Alice replays Bob's reply";
      }
      return "Alice decrypts Bob's reply";
    case "AliceRecvForgedRatchet":
      return "Forged Signal packet rejected by Alice [bad MAC]";
    case "BobRecvForgedSameChain":
      return "Forged Signal packet rejected by Bob [bad MAC]";
    case "BobRecvForgedPreKey":
      return "Forged PreKey packet rejected by Bob [bad MAC]";
    case "Done":
      return null;
    default:
      return action;
  }
};
