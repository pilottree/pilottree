//! Who may read and write the shared memory of a node, and what becomes of
//! what is written.

mod common;

use common::*;
use pilottree_core::authz::{
    Actor, AiPolicy, Effect, HandoverAction, HandoverFacts, Refusal, SessionFacts, Written,
};
use proptest::prelude::*;

/// root(0) ─ 1 (a repository) ─ 2
///         └ 3 (another project's service)
///
/// - account 1 owns the project: `memory.approve` on the root, and reads
///   and writes everywhere;
/// - account 2 is a member: reads and writes on the repository;
/// - account 3 reads the repository's memory and writes nothing;
/// - account 4 sees the tree and nothing more.
fn world() -> World {
    let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    world.policy(0, AiPolicy::Full);
    for member in 1..=4 {
        world.grant(user(member), 0, VIEW, Effect::Allow);
    }
    for capability in [MEMORY_READ, MEMORY_WRITE, MEMORY_APPROVE] {
        world.grant(user(1), 0, capability, Effect::Allow);
    }
    world.grant(user(2), 1, MEMORY_READ, Effect::Allow);
    world.grant(user(2), 1, MEMORY_WRITE, Effect::Allow);
    world.grant(user(3), 1, MEMORY_READ, Effect::Allow);
    world
}

fn reads(world: &World, actor: Actor, on: u128) -> Result<(), Refusal> {
    world.snapshot().check_memory_read(actor, node(on), now())
}

fn writes(world: &World, actor: Actor, on: u128, unreviewed: bool) -> Result<Written, Refusal> {
    world
        .snapshot()
        .memory_write(actor, node(on), unreviewed, now())
}

fn decides(world: &World, actor: Actor, on: u128) -> Result<(), Refusal> {
    world
        .snapshot()
        .check_memory_decision(actor, node(on), now())
}

#[test]
fn memory_is_read_where_it_is_granted_and_below() {
    let world = world();
    for (who, on) in [(1, 0), (1, 3), (2, 1), (2, 2), (3, 2)] {
        assert_eq!(reads(&world, human(who), on), Ok(()), "{who} on {on}");
    }
    // Not above where it was granted, not beside it, not with sight alone.
    for (who, on) in [(2, 0), (2, 3), (3, 3), (4, 1), (4, 0)] {
        assert_eq!(
            reads(&world, human(who), on),
            Err(Refusal::NotAllowed {
                capability: MEMORY_READ,
                node: node(on)
            }),
            "{who} on {on}"
        );
    }
    // Taken back on one node: not read there, still read beside it.
    let mut closed = self::world();
    closed.grant(user(2), 2, MEMORY_READ, Effect::Deny);
    assert!(reads(&closed, human(2), 2).is_err());
    assert_eq!(reads(&closed, human(2), 1), Ok(()));
}

#[test]
fn an_ai_reads_what_its_owner_reads_unless_the_node_says_otherwise() {
    let mut world = world();
    assert_eq!(reads(&world, ai(2), 2), Ok(()));
    // Never more than its owner.
    assert!(reads(&world, ai(2), 3).is_err());
    assert!(reads(&world, ai(4), 1).is_err());
    // Where no AI acts, none reads.
    world.policy(2, AiPolicy::Off);
    assert!(reads(&world, ai(2), 2).is_err());
    assert_eq!(reads(&world, ai(2), 1), Ok(()));
    assert_eq!(reads(&world, human(2), 2), Ok(()));
    // Under an emergency stop neither.
    let mut stopped = self::world();
    stopped.halt(1);
    assert!(reads(&stopped, ai(2), 2).is_err());
    assert_eq!(reads(&stopped, human(2), 2), Ok(()));
    // "Ask first" is not reading: a search cannot wait for a person.
    let mut asking = self::world();
    asking.grant(ai_of(2), 1, MEMORY_READ, Effect::Approval);
    assert!(reads(&asking, ai(2), 2).is_err());
    let mut person = self::world();
    person.grant(user(4), 1, MEMORY_READ, Effect::Approval);
    assert!(reads(&person, human(4), 1).is_err());
}

#[test]
fn what_is_written_waits_for_someone_unless_nobody_need_look() {
    let world = world();
    // Reviewed first, as installed: a member's entry is a proposal.
    assert_eq!(writes(&world, human(2), 2, false), Ok(Written::Proposed));
    // Whoever could approve it themselves need not wait for themselves.
    assert_eq!(writes(&world, human(1), 2, false), Ok(Written::Active));
    // A project that lets entries take effect unreviewed.
    assert_eq!(writes(&world, human(2), 2, true), Ok(Written::Active));
    // Reading is not writing, whatever the project lets through.
    for unreviewed in [false, true] {
        assert_eq!(
            writes(&world, human(3), 2, unreviewed),
            Err(Refusal::NotAllowed {
                capability: MEMORY_WRITE,
                node: node(2)
            })
        );
        assert!(writes(&world, human(2), 3, unreviewed).is_err());
    }
    // Someone held to "ask first" always waits.
    let mut asking = self::world();
    asking.grant(user(4), 1, MEMORY_READ, Effect::Allow);
    asking.grant(user(4), 1, MEMORY_WRITE, Effect::Approval);
    assert_eq!(writes(&asking, human(4), 1, true), Ok(Written::Proposed));
    // Nobody writes to a memory they may not read — nor marks anything
    // in it — whatever else they were given.
    let mut blind = self::world();
    blind.grant(user(4), 1, MEMORY_WRITE, Effect::Allow);
    blind.grant(user(4), 1, MEMORY_APPROVE, Effect::Allow);
    assert_eq!(
        writes(&blind, human(4), 1, true),
        Err(Refusal::NotAllowed {
            capability: MEMORY_READ,
            node: node(1)
        })
    );
    assert!(
        blind
            .snapshot()
            .check_memory_narrowing(human(4), node(1), now())
            .is_err()
    );
}

#[test]
fn an_ais_entry_takes_effect_only_where_the_policy_and_the_project_let_it() {
    let mut world = world();
    // Its owner could approve; the AI cannot, and so it waits.
    assert_eq!(writes(&world, ai(1), 2, false), Ok(Written::Proposed));
    assert_eq!(writes(&world, ai(2), 2, false), Ok(Written::Proposed));
    // Unreviewed, on a node whose policy is full.
    assert_eq!(writes(&world, ai(2), 2, true), Ok(Written::Active));
    // On a node where an AI asks first, a person looks — whatever the
    // project lets through.
    world.policy(2, AiPolicy::Approval);
    assert_eq!(writes(&world, ai(2), 2, true), Ok(Written::Proposed));
    assert_eq!(writes(&world, ai(1), 2, true), Ok(Written::Proposed));
    // Where an AI only reads, it writes nothing.
    world.policy(2, AiPolicy::Read);
    assert!(writes(&world, ai(2), 2, true).is_err());
    assert_eq!(reads(&world, ai(2), 2), Ok(()));
    // Never more than its owner.
    assert!(writes(&world, ai(3), 1, true).is_err());
}

#[test]
fn approving_and_revoking_are_a_persons_with_the_capability() {
    let mut world = world();
    assert_eq!(decides(&world, human(1), 2), Ok(()));
    for other in [2, 3, 4] {
        assert_eq!(
            decides(&world, human(other), 2),
            Err(Refusal::NotAllowed {
                capability: MEMORY_APPROVE,
                node: node(2)
            }),
            "account {other}"
        );
    }
    // An AI decides nothing about what other sessions are told.
    assert_eq!(decides(&world, ai(1), 2), Err(Refusal::NotHuman));
    // "Ask first" on deciding is not deciding.
    world.grant(user(4), 1, MEMORY_APPROVE, Effect::Approval);
    assert!(decides(&world, human(4), 1).is_err());
}

#[test]
fn marking_an_entry_as_out_of_date_only_narrows() {
    let mut world = world();
    let narrows = |world: &World, actor, on| {
        world
            .snapshot()
            .check_memory_narrowing(actor, node(on), now())
    };
    assert_eq!(narrows(&world, human(2), 2), Ok(()));
    assert_eq!(narrows(&world, ai(2), 2), Ok(()));
    assert!(narrows(&world, human(3), 2).is_err());
    assert!(narrows(&world, human(2), 3).is_err());
    // Asked to ask first: marking is still theirs.
    world.policy(2, AiPolicy::Approval);
    assert_eq!(narrows(&world, ai(2), 2), Ok(()));
    world.policy(2, AiPolicy::Read);
    assert!(narrows(&world, ai(2), 2).is_err());
}

const GRANTED: [&str; 4] = [VIEW, MEMORY_READ, MEMORY_WRITE, MEMORY_APPROVE];

fn effects() -> impl Strategy<Value = Effect> {
    prop_oneof![
        Just(Effect::Allow),
        Just(Effect::Approval),
        Just(Effect::Deny)
    ]
}

fn policies() -> impl Strategy<Value = AiPolicy> {
    prop_oneof![
        Just(AiPolicy::Off),
        Just(AiPolicy::Read),
        Just(AiPolicy::Approval),
        Just(AiPolicy::Full)
    ]
}

/// A session of account 2 about node 2, on the machine (node 3), handed
/// to `to`.
fn handover(to: Option<u128>) -> HandoverFacts {
    HandoverFacts {
        session: SessionFacts {
            owner: account(2),
            node: node(2),
            machine: node(3),
            watchable: true,
        },
        to: to.map(account),
    }
}

fn hands(
    world: &World,
    actor: Actor,
    to: Option<u128>,
    action: HandoverAction,
) -> Result<(), Refusal> {
    world
        .snapshot()
        .check_handover(actor, &handover(to), action, now())
}

#[test]
fn work_is_handed_over_by_its_owner_and_taken_by_whom_it_is_for() {
    let mut world = world();
    world.grant(user(2), 1, SESSION_MANAGE, Effect::Allow);
    world.grant(user(2), 3, SESSION_MANAGE, Effect::Allow);
    use HandoverAction::{Give, Read, Take, Withdraw};

    // Giving: the session's owner, while they may still work in it.
    assert_eq!(hands(&world, human(2), None, Give), Ok(()));
    assert_eq!(
        hands(&world, human(1), None, Give),
        Err(Refusal::NotSessionOwner)
    );
    assert_eq!(hands(&world, ai(2), None, Give), Err(Refusal::NotHuman));
    let mut left = self::world();
    left.grant(user(2), 3, SESSION_MANAGE, Effect::Allow);
    assert!(hands(&left, human(2), None, Give).is_err());

    // For nobody in particular: whoever sees the node reads and takes it.
    for who in [1, 3, 4] {
        assert_eq!(hands(&world, human(who), None, Read), Ok(()), "{who}");
        assert_eq!(hands(&world, human(who), None, Take), Ok(()), "{who}");
    }
    // For one person: that person, and the giver reads it still.
    assert_eq!(hands(&world, human(3), Some(3), Take), Ok(()));
    assert_eq!(hands(&world, human(2), Some(3), Read), Ok(()));
    for action in [Read, Take] {
        assert_eq!(
            hands(&world, human(4), Some(3), action),
            Err(Refusal::NotForThem),
            "{action:?}"
        );
        // Not even the project's owner: the note was written to someone.
        assert_eq!(
            hands(&world, human(1), Some(3), action),
            Err(Refusal::NotForThem)
        );
    }
    // Nobody takes their own; only the giver takes the offer back.
    assert_eq!(
        hands(&world, human(2), None, Take),
        Err(Refusal::OwnRequest)
    );
    assert_eq!(hands(&world, human(2), Some(3), Withdraw), Ok(()));
    assert_eq!(
        hands(&world, human(3), Some(3), Withdraw),
        Err(Refusal::NotSessionOwner)
    );
    // Never an AI, and never without sight of the node.
    for action in [Read, Take, Withdraw] {
        assert_eq!(
            hands(&world, ai(3), Some(3), action),
            Err(Refusal::NotHuman)
        );
    }
    let mut hidden = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    hidden.grant(user(1), 0, VIEW, Effect::Allow);
    for action in [Read, Take] {
        assert_eq!(
            hands(&hidden, human(4), Some(4), action),
            Err(Refusal::NotAllowed {
                capability: VIEW,
                node: node(2)
            })
        );
    }
    // The giver reads their own with nothing left.
    assert_eq!(hands(&hidden, human(2), None, Read), Ok(()));
}

proptest! {
    /// Whatever is granted: an AI never reads or writes what its owner may
    /// not; nothing takes effect unreviewed that the project did not let
    /// through, unless a person who could approve it wrote it; and what
    /// is read rests on a grant that allows reading.
    #[test]
    fn nothing_gets_past_the_owner_or_the_review(
        grants in prop::collection::vec((1u128..=4, 0u128..=3, 0usize..GRANTED.len(), effects()), 0..24),
        policy in policies(),
        actor in 1u128..=4,
        on in 0u128..=3,
        unreviewed in any::<bool>(),
    ) {
        let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
        world.policy(0, policy);
        for (who, at, capability, effect) in grants {
            let capability = GRANTED[capability];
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
        let (person, its_ai) = (human(actor), ai(actor));

        if snapshot.check_memory_read(its_ai, node(on), now()).is_ok() {
            prop_assert!(snapshot.check_memory_read(person, node(on), now()).is_ok());
            prop_assert!(policy != AiPolicy::Off);
        }
        if snapshot.check_memory_read(person, node(on), now()).is_ok() {
            prop_assert_eq!(world.effect(person, on, MEMORY_READ), Effect::Allow);
        }
        if let Ok(written) = snapshot.memory_write(its_ai, node(on), unreviewed, now()) {
            prop_assert!(snapshot.memory_write(person, node(on), unreviewed, now()).is_ok());
            prop_assert!(matches!(policy, AiPolicy::Approval | AiPolicy::Full));
            if written == Written::Active {
                prop_assert!(unreviewed && policy == AiPolicy::Full);
            }
        }
        if snapshot.memory_write(person, node(on), unreviewed, now()).is_ok() {
            prop_assert!(snapshot.check_memory_read(person, node(on), now()).is_ok());
        }
        if snapshot.memory_write(person, node(on), unreviewed, now()) == Ok(Written::Active) {
            prop_assert_eq!(world.effect(person, on, MEMORY_WRITE), Effect::Allow);
            prop_assert!(unreviewed || world.effect(person, on, MEMORY_APPROVE) == Effect::Allow);
        }
        prop_assert!(snapshot.check_memory_decision(its_ai, node(on), now()).is_err());
    }
}
