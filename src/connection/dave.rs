use super::builders::{dave_binary, transition_ready_message};
use super::*;

/// Apply one DAVE event to the session and emit any required gateway response.
pub(super) fn handle_dave_event(
    dave: &mut DaveEncryptor,
    roster: &mut HashSet<u64>,
    event: DaveEvent,
    ws_tx: &mpsc::UnboundedSender<Message>,
) {
    match event {
        DaveEvent::Binary { op, payload } => {
            handle_dave_binary(dave, roster, op, &payload, ws_tx);
        }
        // The roster of users the gateway has announced, which MLS Add proposals are validated
        // against.
        DaveEvent::UsersConnected { user_ids } => roster.extend(user_ids),
        DaveEvent::UserDisconnected { user_id } => {
            roster.remove(&user_id);
        }
        // A repeated op 4 replaces the encryption session. Rebuilding the MLS session here is what
        // the reference does; our key package has to go out for the new group.
        DaveEvent::SessionDescription {
            dave_protocol_version,
            ..
        } => match dave.reinit_with_version(dave_protocol_version) {
            Ok(()) => {
                tracing::info!(
                    dave_protocol_version,
                    "DAVE: new session description applied"
                );
                if dave_protocol_version > 0 {
                    send_key_package(dave, ws_tx);
                }
            }
            Err(error) => tracing::warn!(
                %error,
                dave_protocol_version,
                "DAVE: failed to apply a new session description"
            ),
        },
        DaveEvent::PrepareTransition {
            protocol_version,
            transition_id,
        } => {
            // davey applies transition 0 (the initial handshake) inside `prepare_transition`.
            if let Err(error) = dave
                .session_mut()
                .prepare_transition(transition_id as u16, protocol_version)
            {
                tracing::warn!(transition_id, %error, "DAVE: failed to prepare transition");
            }
            // Transition 0 is the initial handshake and is not acknowledged.
            if transition_id != 0 {
                let _ = ws_tx.send(transition_ready_message(transition_id));
            }
        }
        DaveEvent::ExecuteTransition { transition_id } => {
            // op 21 only prepared a non-zero id; the keys switch now.
            if let Err(error) = dave.session_mut().execute_transition(transition_id as u16) {
                tracing::warn!(transition_id, %error, "DAVE: failed to execute transition");
            }
        }
        DaveEvent::PrepareEpoch {
            protocol_version,
            epoch,
        } => {
            tracing::debug!(protocol_version, epoch, "DAVE prepare epoch");
            // Epoch 1 means a fresh MLS group, so reinit first: otherwise davey rejects its
            // proposals with `Wrong Epoch` / `AlreadyInGroup` and every frame fails to encrypt.
            // The epoch's own version decides the session, not the version from the last op 4.
            if epoch == 1 {
                match dave.reinit_with_version(protocol_version) {
                    Ok(()) if protocol_version > 0 => send_key_package(dave, ws_tx),
                    Ok(()) => {}
                    Err(error) => {
                        tracing::warn!(%error, "DAVE: failed to reinit session for new epoch")
                    }
                }
            }
        }
    }
}

/// Create a fresh MLS key package and queue it as op 26. Sent on `SESSION_DESCRIPTION` and again
/// on an op-24 prepare-epoch; davey builds a new single-use package per call.
pub(super) fn send_key_package(dave: &mut DaveEncryptor, ws_tx: &mpsc::UnboundedSender<Message>) {
    match dave.session_mut().create_key_package() {
        Ok(key_package) => {
            tracing::debug!("DAVE: sending key package");
            let _ = ws_tx.send(dave_binary(OP_DAVE_MLS_KEY_PACKAGE, &key_package));
        }
        Err(error) => tracing::warn!(%error, "DAVE: failed to create key package"),
    }
}

/// Apply one inbound binary MLS op, sending any gateway response via `ws_tx`. Per-op framing (the
/// op-27 operation type, the op-29/30 transition id) is stripped before davey sees the MLS bytes.
pub(super) fn handle_dave_binary(
    dave: &mut DaveEncryptor,
    roster: &HashSet<u64>,
    op: u8,
    payload: &[u8],
    ws_tx: &mpsc::UnboundedSender<Message>,
) {
    match op {
        OP_DAVE_MLS_EXTERNAL_SENDER => {
            // Only the external sender is set here. The key package goes out on
            // `SESSION_DESCRIPTION` and on op-24 prepare-epoch, not in response to op 25.
            match dave.session_mut().set_external_sender(payload) {
                Ok(()) => tracing::debug!("DAVE: external sender set"),
                Err(error) => tracing::warn!(%error, "DAVE: failed to set external sender"),
            }
        }
        OP_DAVE_MLS_PROPOSALS => {
            let Some((operation_type, proposals)) = split_proposals(payload) else {
                return;
            };
            // davey needs the recognized-user roster to run its `UnexpectedUser` check; `None`
            // skips it and lets an id the gateway never announced into the group.
            let expected = expected_user_ids(roster, dave.session().user_id());
            match dave
                .session_mut()
                .process_proposals(operation_type, proposals, Some(&expected))
            {
                Ok(Some(commit_welcome)) => {
                    let mut out = commit_welcome.commit;
                    if let Some(welcome) = commit_welcome.welcome {
                        out.extend_from_slice(&welcome);
                    }
                    tracing::debug!(
                        ?operation_type,
                        "DAVE: proposals processed, sending commit/welcome"
                    );
                    let _ = ws_tx.send(dave_binary(OP_DAVE_MLS_COMMIT_WELCOME, &out));
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(%error, "DAVE: failed to process proposals");
                }
            }
        }
        OP_DAVE_MLS_ANNOUNCE_COMMIT_TRANSITION => {
            let Some((transition_id, commit)) = strip_transition_id(payload) else {
                return;
            };
            match dave.session_mut().process_commit(commit) {
                // `false` is a routine broadcast that lands before our own join finishes; treating
                // it as invalid loops op 31 and leaves us in plaintext.
                Ok(false) => tracing::debug!(transition_id, "DAVE: commit ignored"),
                Ok(true) => match prepare_transition(dave, transition_id) {
                    Ok(()) => {
                        tracing::debug!(transition_id, "DAVE: commit processed");
                        send_transition_ready(transition_id, ws_tx);
                    }
                    Err(error) => {
                        tracing::warn!(transition_id, %error, "DAVE: failed to prepare transition");
                        recover_from_invalid(dave, transition_id, ws_tx);
                    }
                },
                Err(error) => {
                    tracing::warn!(transition_id, %error, "DAVE: invalid commit, requesting re-add");
                    recover_from_invalid(dave, transition_id, ws_tx);
                }
            }
        }
        OP_DAVE_MLS_WELCOME => {
            let Some((transition_id, welcome)) = strip_transition_id(payload) else {
                return;
            };
            // davey rejects a welcome naming a user the gateway never announced.
            let expected = expected_user_ids(roster, dave.session().user_id());
            match dave.session_mut().process_welcome(welcome, Some(&expected)) {
                Ok(()) => match prepare_transition(dave, transition_id) {
                    Ok(()) => {
                        tracing::debug!(transition_id, "DAVE: welcome processed, group active");
                        send_transition_ready(transition_id, ws_tx);
                    }
                    Err(error) => {
                        tracing::warn!(transition_id, %error, "DAVE: failed to prepare transition");
                        reject_welcome(dave, transition_id, ws_tx);
                    }
                },
                // No reinit here: a duplicate welcome would tear down the group we are already
                // encrypting with, so only report it and ask to be re-added.
                Err(error) => {
                    tracing::warn!(transition_id, %error, "DAVE: invalid welcome, requesting re-add");
                    reject_welcome(dave, transition_id, ws_tx);
                }
            }
        }
        _ => {}
    }
}

/// Hand a processed epoch to davey so its keys switch when the gateway sends op 22. davey applies
/// transition 0 itself, inside `prepare_transition`.
fn prepare_transition(
    dave: &mut DaveEncryptor,
    transition_id: u16,
) -> Result<(), crate::dave::davey::errors::TransitionError> {
    let protocol_version = dave.session().protocol_version().get();
    dave.session_mut()
        .prepare_transition(transition_id, protocol_version)
}

/// Report a welcome we could not apply, then re-send our key package so the gateway re-adds us.
fn reject_welcome(
    dave: &mut DaveEncryptor,
    transition_id: u16,
    ws_tx: &mpsc::UnboundedSender<Message>,
) {
    let _ = ws_tx.send(invalid_commit_welcome_message(transition_id));
    send_key_package(dave, ws_tx);
}

/// Ack an applied commit or welcome so the gateway can complete the transition for the whole
/// channel. Transition 0 is the initial handshake and is never acked.
fn send_transition_ready(transition_id: u16, ws_tx: &mpsc::UnboundedSender<Message>) {
    if transition_id != 0 {
        let _ = ws_tx.send(transition_ready_message(transition_id as u64));
    }
}

/// Report a bad commit (op 31), reinit, and re-send our key package so the gateway re-adds us.
/// Without the reinit davey would reject the next welcome with `AlreadyInGroup`.
pub(super) fn recover_from_invalid(
    dave: &mut DaveEncryptor,
    transition_id: u16,
    ws_tx: &mpsc::UnboundedSender<Message>,
) {
    let _ = ws_tx.send(invalid_commit_welcome_message(transition_id));
    if let Err(error) = dave.reinit() {
        tracing::warn!(%error, "DAVE: failed to reinit after invalid commit/welcome");
    }
    send_key_package(dave, ws_tx);
}

/// The recognized-user roster plus our own id (we are always a legitimate member of our own group).
fn expected_user_ids(roster: &HashSet<u64>, self_user_id: u64) -> Vec<u64> {
    let mut ids = Vec::with_capacity(roster.len() + 1);
    ids.extend(roster.iter().copied());
    ids.push(self_user_id);
    ids
}

/// Split an op-27 payload into its operation type and the raw MLS proposals:
/// `[operation_type: u8][proposals…]`. `None` if it is empty or the type is unknown.
pub(super) fn split_proposals(payload: &[u8]) -> Option<(ProposalsOperationType, &[u8])> {
    let (&optype, proposals) = payload.split_first()?;
    let operation_type = match optype {
        0 => ProposalsOperationType::APPEND,
        1 => ProposalsOperationType::REVOKE,
        other => {
            tracing::warn!(
                operation_type = other,
                "DAVE: unknown proposals operation type"
            );
            return None;
        }
    };
    Some((operation_type, proposals))
}

/// Split an op-29 or op-30 payload into its 2-byte big-endian `transition_id` and the trailing MLS
/// commit or welcome bytes.
pub(super) fn strip_transition_id(payload: &[u8]) -> Option<(u16, &[u8])> {
    let (id_bytes, mls) = payload.split_at_checked(2)?;
    Some((u16::from_be_bytes([id_bytes[0], id_bytes[1]]), mls))
}

/// Op 31 `dave_mls_invalid_commit_welcome`: a JSON (not binary) message naming the transition whose
/// commit or welcome we could not process, asking the gateway to re-add us.
pub(super) fn invalid_commit_welcome_message(transition_id: u16) -> Message {
    Message::text(
        json!({
            "op": OP_DAVE_MLS_INVALID_COMMIT_WELCOME,
            "d": { "transition_id": transition_id }
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roster_tracks_gateway_users_and_always_expects_self() {
        let mut dave = DaveEncryptor::new(7, 9).expect("create session");
        let mut roster = HashSet::new();
        let (ws_tx, _ws_rx) = mpsc::unbounded_channel();

        for event in [
            DaveEvent::UsersConnected {
                user_ids: vec![1, 2],
            },
            DaveEvent::UserDisconnected { user_id: 1 },
        ] {
            handle_dave_event(&mut dave, &mut roster, event, &ws_tx);
        }
        assert_eq!(roster, HashSet::from([2]));

        let mut expected = expected_user_ids(&roster, dave.session().user_id());
        expected.sort_unstable();
        assert_eq!(expected, vec![2, 7], "roster plus self");
    }

    // Op 24 carries its own protocol version; the epoch must be rebuilt at that version, not at
    // whatever the last SESSION_DESCRIPTION left behind. A v0 epoch also sends no key package.
    #[test]
    fn a_prepare_epoch_uses_the_announced_version() {
        let mut dave = DaveEncryptor::new(7, 9).expect("create session");
        let mut roster = HashSet::new();
        let (ws_tx, mut ws_rx) = mpsc::unbounded_channel();

        handle_dave_event(
            &mut dave,
            &mut roster,
            DaveEvent::PrepareEpoch {
                protocol_version: 0,
                epoch: 1,
            },
            &ws_tx,
        );
        assert!(
            ws_rx.try_recv().is_err(),
            "a v0 epoch must not send a key package"
        );

        handle_dave_event(
            &mut dave,
            &mut roster,
            DaveEvent::PrepareEpoch {
                protocol_version: 1,
                epoch: 1,
            },
            &ws_tx,
        );
        assert!(
            ws_rx.try_recv().is_ok(),
            "a v1 epoch must send a key package"
        );
    }
}
