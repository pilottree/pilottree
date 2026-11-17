//! Who may do what with a session.

mod common;

use SessionAction::{Archive, Attach, Configure, Create, Purge, Start, Stop, Watch};
use common::*;
use pilottree_core::authz::{Actor, Effect, Refusal, SessionAction, SessionFacts};

/// root(0) ─ 1 (a repository) ─ 2
///         └ 3 (a machine)
///
/// - account 1 owns the project: `grant.manage` on the root, and nothing
///   about sessions;
/// - account 2 is a developer: `session.manage` on the repository and on
///   the machine;
/// - account 3 may watch sessions on the repository;
/// - account 4 may start sessions on the repository but not on the machine.
///
/// All of them see the whole tree.
fn world() -> World {
    let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    for capability in [VIEW, GRANT_MANAGE] {
        world.grant(user(1), 0, capability, Effect::Allow);
    }
    // Everyone sees the tree: without that nothing else counts.
    for member in [2, 3, 4] {
        world.grant(user(member), 0, VIEW, Effect::Allow);
    }
    world.grant(user(2), 1, SESSION_MANAGE, Effect::Allow);
    world.grant(user(2), 3, SESSION_MANAGE, Effect::Allow);
    world.grant(user(3), 1, SESSION_WATCH, Effect::Allow);
    world.grant(user(4), 1, SESSION_MANAGE, Effect::Allow);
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

fn check(
    world: &World,
    actor: Actor,
    facts: &SessionFacts,
    action: SessionAction,
) -> Result<(), Refusal> {
    world.snapshot().check_session(actor, facts, action, now())
}

#[test]
fn its_owner_starts_it_and_types_into_it() {
    let world = world();
    for action in [
        Create, Start, Attach, Watch, Stop, Archive, Purge, Configure,
    ] {
        assert_eq!(
            check(&world, human(2), &session(), action),
            Ok(()),
            "{action:?}"
        );
    }
}

#[test]
fn nobody_else_types_into_it_whatever_they_are_allowed() {
    let mut world = world();
    // The owner of the whole project, given everything there is to give.
    world.grant(user(1), 0, SESSION_MANAGE, Effect::Allow);
    world.grant(user(1), 0, SESSION_WATCH, Effect::Allow);
    for action in [Create, Start, Attach, Configure] {
        assert_eq!(
            check(&world, human(1), &session(), action),
            Err(Refusal::NotSessionOwner),
            "{action:?}"
        );
    }
}

#[test]
fn a_session_needs_the_capability_on_what_it_is_about_and_on_the_machine() {
    let world = world();
    // Account 4 may have sessions about the repository — not on this machine.
    let theirs = SessionFacts {
        owner: account(4),
        ..session()
    };
    assert_eq!(
        check(&world, human(4), &theirs, Create),
        Err(Refusal::NotAllowed {
            capability: SESSION_MANAGE,
            node: node(3)
        })
    );
    // Account 2 may use the machine — not for something it has no say on.
    let elsewhere = SessionFacts {
        node: node(0),
        ..session()
    };
    assert_eq!(
        check(&world, human(2), &elsewhere, Create),
        Err(Refusal::NotAllowed {
            capability: SESSION_MANAGE,
            node: node(0)
        })
    );
}

#[test]
fn an_owner_who_lost_the_capability_can_end_the_session_and_no_longer_use_it() {
    let mut world = world();
    world.grant(user(2), 1, SESSION_MANAGE, Effect::Deny);
    for action in [Start, Attach] {
        assert!(
            check(&world, human(2), &session(), action).is_err(),
            "{action:?}"
        );
    }
    for action in [Stop, Archive, Purge, Watch] {
        assert_eq!(
            check(&world, human(2), &session(), action),
            Ok(()),
            "{action:?}"
        );
    }
}

#[test]
fn someone_else_watches_only_with_the_capability_and_the_owners_leave() {
    let world = world();
    assert_eq!(check(&world, human(3), &session(), Watch), Ok(()));
    // Allowed to look, never to type.
    assert_eq!(
        check(&world, human(3), &session(), Attach),
        Err(Refusal::NotSessionOwner)
    );
    // Without the capability: no.
    assert_eq!(
        check(&world, human(4), &session(), Watch),
        Err(Refusal::NotAllowed {
            capability: SESSION_WATCH,
            node: node(2)
        })
    );
    // Closed by its owner: not even with it — nor for the project's owner.
    let closed = SessionFacts {
        watchable: false,
        ..session()
    };
    assert_eq!(
        check(&world, human(3), &closed, Watch),
        Err(Refusal::NotWatchable)
    );
    assert_eq!(
        check(&world, human(1), &closed, Watch),
        Err(Refusal::NotWatchable)
    );
    // Its owner still sees their own.
    assert_eq!(check(&world, human(2), &closed, Watch), Ok(()));
}

#[test]
fn whoever_manages_the_node_can_end_a_session_left_running() {
    let world = world();
    for action in [Stop, Archive, Purge] {
        assert_eq!(
            check(&world, human(1), &session(), action),
            Ok(()),
            "{action:?}"
        );
        // Watching it, or having sessions of one's own there, is not managing.
        for other in [3, 4] {
            assert_eq!(
                check(&world, human(other), &session(), action),
                Err(Refusal::NoGrantManage(node(2))),
                "{action:?} by {other}"
            );
        }
    }
}

#[test]
fn an_ai_does_none_of_it() {
    let world = world();
    for action in [
        Create, Start, Attach, Watch, Stop, Archive, Purge, Configure,
    ] {
        assert_eq!(
            check(&world, ai(2), &session(), action),
            Err(Refusal::NotHuman),
            "{action:?}"
        );
    }
}

#[test]
fn a_grant_that_has_run_out_no_longer_counts() {
    let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    world.grant(user(2), 0, VIEW, Effect::Allow);
    world.grant(user(2), 3, SESSION_MANAGE, Effect::Allow);
    world.grant_until(
        user(2),
        1,
        SESSION_MANAGE,
        Effect::Allow,
        Some(minutes_from_now(10)),
    );
    let snapshot = world.snapshot();
    assert_eq!(
        snapshot.check_session(human(2), &session(), Attach, now()),
        Ok(())
    );
    assert_eq!(
        snapshot.check_session(human(2), &session(), Attach, minutes_from_now(11)),
        Err(Refusal::NotAllowed {
            capability: SESSION_MANAGE,
            node: node(2)
        })
    );
}
