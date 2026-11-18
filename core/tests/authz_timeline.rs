//! Who may see, undo and redact what a session did, and who may send its
//! work to the main branch.

mod common;

use common::*;
use pilottree_core::authz::{
    Actor, DeliveryAction, DeliveryFacts, Effect, Refusal, SessionFacts, TurnAction,
};
use proptest::prelude::*;

/// root(0) ─ 1 (a repository) ─ 2
///         └ 3 (a machine)
///
/// - account 1 owns the project: `grant.manage`, `deliver.approve` and
///   `transcript.manage` on the root;
/// - account 2 is a developer: `session.manage` on the repository and on
///   the machine, and reads conversations everywhere;
/// - account 3 reviews: `deliver.approve` and `transcript.read` on the
///   repository;
/// - account 4 sees the tree and nothing more.
fn world() -> World {
    let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    for member in 1..=4 {
        world.grant(user(member), 0, VIEW, Effect::Allow);
    }
    for capability in [GRANT_MANAGE, DELIVER_APPROVE, TRANSCRIPT_MANAGE] {
        world.grant(user(1), 0, capability, Effect::Allow);
    }
    world.grant(user(2), 1, SESSION_MANAGE, Effect::Allow);
    world.grant(user(2), 3, SESSION_MANAGE, Effect::Allow);
    world.grant(user(2), 0, TRANSCRIPT_READ, Effect::Allow);
    world.grant(user(3), 1, DELIVER_APPROVE, Effect::Allow);
    world.grant(user(3), 1, TRANSCRIPT_READ, Effect::Allow);
    world
}

/// A session of account 2 about node 2, on the machine.
fn session() -> SessionFacts {
    SessionFacts {
        owner: account(2),
        node: node(2),
        machine: node(3),
        watchable: true,
    }
}

fn delivery() -> DeliveryFacts {
    DeliveryFacts {
        session: session(),
        submitter: account(2),
        own_approval: false,
    }
}

fn turn(world: &World, actor: Actor, action: TurnAction) -> Result<(), Refusal> {
    world
        .snapshot()
        .check_turn(actor, &session(), action, now())
}

fn deliver(
    world: &World,
    actor: Actor,
    facts: &DeliveryFacts,
    action: DeliveryAction,
) -> Result<(), Refusal> {
    world.snapshot().check_delivery(actor, facts, action, now())
}

#[test]
fn everyone_always_reads_their_own() {
    // The owner, with nothing left: not even sight of the node.
    let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    world.grant(user(1), 0, VIEW, Effect::Allow);
    world.grant(user(1), 0, GRANT_MANAGE, Effect::Allow);
    for action in [TurnAction::See, TurnAction::Read] {
        assert_eq!(turn(&world, human(2), action), Ok(()), "{action:?}");
    }
}

#[test]
fn seeing_a_turn_takes_sight_of_the_node_and_reading_it_takes_more() {
    let world = world();
    // Sees the tree, was not given the conversations.
    assert_eq!(turn(&world, human(4), TurnAction::See), Ok(()));
    assert_eq!(
        turn(&world, human(4), TurnAction::Read),
        Err(Refusal::NotAllowed {
            capability: TRANSCRIPT_READ,
            node: node(2)
        })
    );
    // Given them on the repository: reads what happened below it.
    assert_eq!(turn(&world, human(3), TurnAction::Read), Ok(()));
    // Managing the project is not reading its conversations.
    assert!(turn(&world, human(1), TurnAction::Read).is_err());

    // Without sight of the node, nothing — whatever else is granted.
    let mut hidden = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    hidden.grant(user(1), 0, VIEW, Effect::Allow);
    hidden.grant(user(1), 0, GRANT_MANAGE, Effect::Allow);
    hidden.grant(user(3), 1, TRANSCRIPT_READ, Effect::Allow);
    assert_eq!(
        turn(&hidden, human(3), TurnAction::See),
        Err(Refusal::NotAllowed {
            capability: VIEW,
            node: node(2)
        })
    );
    assert!(turn(&hidden, human(3), TurnAction::Read).is_err());
}

#[test]
fn reading_can_be_taken_back_node_by_node() {
    let mut world = world();
    // SPEC §5: conversations are open to members unless a node closes them.
    world.grant(user(3), 2, TRANSCRIPT_READ, Effect::Deny);
    assert!(turn(&world, human(3), TurnAction::Read).is_err());
    // What it happened on is still seen.
    assert_eq!(turn(&world, human(3), TurnAction::See), Ok(()));
    // And "ask first" is not "allowed".
    let mut asking = self::world();
    asking.grant(user(4), 1, TRANSCRIPT_READ, Effect::Approval);
    assert!(turn(&asking, human(4), TurnAction::Read).is_err());
}

#[test]
fn only_its_owner_undoes_a_turn_and_only_while_the_session_is_theirs_to_use() {
    let mut world = world();
    assert_eq!(turn(&world, human(2), TurnAction::Revert), Ok(()));
    // Whoever owns the project, given everything there is to give.
    world.grant(user(1), 0, SESSION_MANAGE, Effect::Allow);
    world.grant(user(1), 0, TRANSCRIPT_READ, Effect::Allow);
    assert_eq!(
        turn(&world, human(1), TurnAction::Revert),
        Err(Refusal::NotSessionOwner)
    );
    assert_eq!(
        turn(&world, human(3), TurnAction::Revert),
        Err(Refusal::NotSessionOwner)
    );
    // The owner, no longer allowed a shell on the machine.
    world.grant(user(2), 3, SESSION_MANAGE, Effect::Deny);
    world.grants.retain(|grant| {
        !(grant.subject == user(2)
            && grant.node == node(3)
            && grant.effect == Effect::Allow
            && grant.capability.as_str() == SESSION_MANAGE)
    });
    assert_eq!(
        turn(&world, human(2), TurnAction::Revert),
        Err(Refusal::NotAllowed {
            capability: SESSION_MANAGE,
            node: node(3)
        })
    );
    // They still read what they did.
    assert_eq!(turn(&world, human(2), TurnAction::Read), Ok(()));
}

#[test]
fn removing_something_from_a_record_takes_the_capability_even_for_its_owner() {
    let world = world();
    assert_eq!(turn(&world, human(1), TurnAction::Redact), Ok(()));
    for other in [2, 3, 4] {
        assert_eq!(
            turn(&world, human(other), TurnAction::Redact),
            Err(Refusal::NotAllowed {
                capability: TRANSCRIPT_MANAGE,
                node: node(2)
            }),
            "account {other}"
        );
    }
}

#[test]
fn an_ai_does_none_of_it() {
    let world = world();
    for action in [
        TurnAction::See,
        TurnAction::Read,
        TurnAction::Revert,
        TurnAction::Redact,
    ] {
        for owner in [1, 2, 3] {
            assert_eq!(
                turn(&world, ai(owner), action),
                Err(Refusal::NotHuman),
                "{action:?}"
            );
        }
    }
    for action in [
        DeliveryAction::Submit,
        DeliveryAction::Withdraw,
        DeliveryAction::Approve,
        DeliveryAction::Reject,
        DeliveryAction::Read,
    ] {
        for owner in [1, 2, 3] {
            assert_eq!(
                deliver(&world, ai(owner), &delivery(), action),
                Err(Refusal::NotHuman),
                "{action:?}"
            );
        }
    }
}

#[test]
fn a_sessions_owner_submits_its_delivery() {
    let mut world = world();
    assert_eq!(
        deliver(&world, human(2), &delivery(), DeliveryAction::Submit),
        Ok(())
    );
    for other in [1, 3, 4] {
        assert_eq!(
            deliver(&world, human(other), &delivery(), DeliveryAction::Submit),
            Err(Refusal::NotSessionOwner),
            "account {other}"
        );
    }
    // Not once the session is no longer theirs to use.
    world.grant(user(2), 2, SESSION_MANAGE, Effect::Deny);
    assert!(deliver(&world, human(2), &delivery(), DeliveryAction::Submit).is_err());
}

#[test]
fn approving_takes_the_capability_and_is_not_for_whoever_asked() {
    let mut world = world();
    assert_eq!(
        deliver(&world, human(3), &delivery(), DeliveryAction::Approve),
        Ok(())
    );
    assert_eq!(
        deliver(&world, human(1), &delivery(), DeliveryAction::Approve),
        Ok(())
    );
    assert_eq!(
        deliver(&world, human(4), &delivery(), DeliveryAction::Approve),
        Err(Refusal::NotAllowed {
            capability: DELIVER_APPROVE,
            node: node(2)
        })
    );
    // The developer is given the capability too: still not their own.
    world.grant(user(2), 1, DELIVER_APPROVE, Effect::Allow);
    assert_eq!(
        deliver(&world, human(2), &delivery(), DeliveryAction::Approve),
        Err(Refusal::OwnRequest)
    );
    // Unless the node says a person may.
    let own = DeliveryFacts {
        own_approval: true,
        ..delivery()
    };
    assert_eq!(
        deliver(&world, human(2), &own, DeliveryAction::Approve),
        Ok(())
    );
    // That lets nobody in who lacks the capability.
    assert!(deliver(&world, human(4), &own, DeliveryAction::Approve).is_err());
    // Submitted by someone else for the owner's session: neither of the
    // two approves it.
    let by_another = DeliveryFacts {
        submitter: account(3),
        ..delivery()
    };
    assert_eq!(
        deliver(&world, human(3), &by_another, DeliveryAction::Approve),
        Err(Refusal::OwnRequest)
    );
    assert_eq!(
        deliver(&world, human(2), &by_another, DeliveryAction::Approve),
        Err(Refusal::OwnRequest)
    );
    // "Ask first" on approving is not being allowed to approve.
    let mut asking = self::world();
    asking.grant(user(4), 1, DELIVER_APPROVE, Effect::Approval);
    assert!(deliver(&asking, human(4), &delivery(), DeliveryAction::Approve).is_err());
}

#[test]
fn what_its_owner_may_no_longer_do_cannot_be_approved() {
    let mut world = world();
    // The merge is made as the owner on the owner's machine.
    world.grant(user(2), 3, SESSION_MANAGE, Effect::Deny);
    assert_eq!(
        deliver(&world, human(3), &delivery(), DeliveryAction::Approve),
        Err(Refusal::RequestNoLongerAllowed)
    );
    // It can still be sent back, or taken back.
    assert_eq!(
        deliver(&world, human(3), &delivery(), DeliveryAction::Reject),
        Ok(())
    );
    assert_eq!(
        deliver(&world, human(2), &delivery(), DeliveryAction::Withdraw),
        Ok(())
    );
}

#[test]
fn a_delivery_is_taken_back_by_whoever_sent_it_or_manages_the_node() {
    let world = world();
    assert_eq!(
        deliver(&world, human(2), &delivery(), DeliveryAction::Withdraw),
        Ok(())
    );
    assert_eq!(
        deliver(&world, human(1), &delivery(), DeliveryAction::Withdraw),
        Ok(())
    );
    for other in [3, 4] {
        assert_eq!(
            deliver(&world, human(other), &delivery(), DeliveryAction::Withdraw),
            Err(Refusal::NoGrantManage(node(2))),
            "account {other}"
        );
    }
    // Sending it back is for those who could have approved it.
    assert_eq!(
        deliver(&world, human(3), &delivery(), DeliveryAction::Reject),
        Ok(())
    );
    for other in [2, 4] {
        assert_eq!(
            deliver(&world, human(other), &delivery(), DeliveryAction::Reject),
            Err(Refusal::NotAllowed {
                capability: DELIVER_APPROVE,
                node: node(2)
            }),
            "account {other}"
        );
    }
}

#[test]
fn what_a_delivery_would_change_is_read_by_whoever_sent_it_reads_the_node_or_decides() {
    let mut world = world();
    world.grant(user(4), 1, DELIVER_APPROVE, Effect::Deny);
    // Sent it; may read conversations there; is to decide.
    for reader in [2, 3, 1] {
        assert_eq!(
            deliver(&world, human(reader), &delivery(), DeliveryAction::Read),
            Ok(()),
            "account {reader}"
        );
    }
    // Sees the tree and nothing more.
    assert_eq!(
        deliver(&world, human(4), &delivery(), DeliveryAction::Read),
        Err(Refusal::NotAllowed {
            capability: TRANSCRIPT_READ,
            node: node(2)
        })
    );
    // Deciding alone is enough; reading alone is enough.
    let mut decides = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    for member in 1..=4 {
        decides.grant(user(member), 0, VIEW, Effect::Allow);
    }
    decides.grant(user(3), 1, DELIVER_APPROVE, Effect::Allow);
    decides.grant(user(4), 1, TRANSCRIPT_READ, Effect::Allow);
    for reader in [3, 4] {
        assert_eq!(
            deliver(&decides, human(reader), &delivery(), DeliveryAction::Read),
            Ok(()),
            "account {reader}"
        );
    }
    assert!(deliver(&decides, human(1), &delivery(), DeliveryAction::Read).is_err());
    // The session's owner reads a delivery of their session whoever sent it.
    let by_another = DeliveryFacts {
        submitter: account(3),
        ..delivery()
    };
    assert_eq!(
        deliver(&decides, human(2), &by_another, DeliveryAction::Read),
        Ok(())
    );
}

#[test]
fn how_deliveries_are_checked_is_set_by_whoever_manages_the_node() {
    let world = world();
    let snapshot = world.snapshot();
    assert_eq!(
        snapshot.check_delivery_setup_change(human(1), node(1), now()),
        Ok(())
    );
    for other in [2, 3, 4] {
        assert_eq!(
            snapshot.check_delivery_setup_change(human(other), node(1), now()),
            Err(Refusal::NoGrantManage(node(1))),
            "account {other}"
        );
    }
    assert_eq!(
        snapshot.check_delivery_setup_change(ai(1), node(1), now()),
        Err(Refusal::NotHuman)
    );
}

const GRANTED: [&str; 6] = [
    VIEW,
    SESSION_MANAGE,
    TRANSCRIPT_READ,
    TRANSCRIPT_MANAGE,
    DELIVER_APPROVE,
    GRANT_MANAGE,
];

fn effects() -> impl Strategy<Value = Effect> {
    prop_oneof![
        Just(Effect::Allow),
        Just(Effect::Approval),
        Just(Effect::Deny)
    ]
}

proptest! {
    /// Whatever is granted to whom: a turn is undone and a delivery sent
    /// only by the session's owner; nobody approves their own; and reading
    /// someone else's conversation always rests on a grant that allows it.
    #[test]
    fn no_grant_makes_someone_else_the_owner(
        grants in prop::collection::vec((1u128..=4, 0u128..=3, 0usize..GRANTED.len(), effects()), 0..24),
        actor in 1u128..=4,
    ) {
        let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
        for (who, at, capability, effect) in grants {
            let capability = GRANTED[capability];
            // Seeing a node cannot wait for an approval.
            if capability == VIEW && effect == Effect::Approval {
                continue;
            }
            let taken = world.grants.iter().any(|grant| {
                grant.subject == user(who) && grant.node == node(at) && grant.capability.as_str() == capability
            });
            if !taken {
                world.grant(user(who), at, capability, effect);
            }
        }
        let snapshot = world.snapshot();
        let facts = delivery();
        let me = human(actor);
        let is_owner = account(actor) == facts.session.owner;

        if snapshot.check_turn(me, &facts.session, TurnAction::Revert, now()).is_ok() {
            prop_assert!(is_owner);
        }
        if snapshot.check_delivery(me, &facts, DeliveryAction::Submit, now()).is_ok() {
            prop_assert!(is_owner);
        }
        if snapshot.check_delivery(me, &facts, DeliveryAction::Approve, now()).is_ok() {
            prop_assert!(!is_owner);
            prop_assert_eq!(world.effect(me, 2, DELIVER_APPROVE), Effect::Allow);
            // And the owner could still have done it.
            prop_assert_eq!(world.effect(human(2), 2, SESSION_MANAGE), Effect::Allow);
            prop_assert_eq!(world.effect(human(2), 3, SESSION_MANAGE), Effect::Allow);
        }
        if !is_owner && snapshot.check_turn(me, &facts.session, TurnAction::Read, now()).is_ok() {
            prop_assert_eq!(world.effect(me, 2, TRANSCRIPT_READ), Effect::Allow);
        }
        if !is_owner && snapshot.check_turn(me, &facts.session, TurnAction::See, now()).is_ok() {
            prop_assert_eq!(world.effect(me, 2, VIEW), Effect::Allow);
        }
        if snapshot.check_turn(me, &facts.session, TurnAction::Redact, now()).is_ok() {
            prop_assert_eq!(world.effect(me, 2, TRANSCRIPT_MANAGE), Effect::Allow);
        }
    }
}
