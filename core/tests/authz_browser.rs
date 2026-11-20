//! Who may do what with a person's own browser, and how far a session's
//! AI may act in it.

mod common;

use common::*;
use pilottree_core::authz::{
    Actor, AiPolicy, BrowserAction, BrowserFacts, Effect, Refusal, SessionFacts,
};
use proptest::prelude::*;

/// root(0) ─ 1 (a project) ─ 2 (a repository)
///         └ 3 (the machine browsers run on)
///
/// - account 1 owns the project: manages grants everywhere;
/// - account 2 is a member with a browser: `browser.use` and
///   `browser.ai_control` on the root;
/// - account 3 may use a browser and nothing more;
/// - account 4 sees the tree.
fn world() -> World {
    let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    world.policy(0, AiPolicy::Full);
    for member in 1..=4 {
        world.grant(user(member), 0, VIEW, Effect::Allow);
    }
    world.grant(user(1), 0, GRANT_MANAGE, Effect::Allow);
    world.grant(user(2), 0, BROWSER_USE, Effect::Allow);
    world.grant(user(2), 0, BROWSER_AI_CONTROL, Effect::Allow);
    world.grant(user(3), 0, BROWSER_USE, Effect::Allow);
    world
}

/// The browser of `owner`, on the machine.
fn browser(owner: u128, lets_ai: bool) -> BrowserFacts {
    BrowserFacts {
        owner: account(owner),
        machine: node(3),
        lets_ai,
    }
}

/// A session of `owner` about the repository, on the machine.
fn session(owner: u128) -> SessionFacts {
    SessionFacts {
        owner: account(owner),
        node: node(2),
        machine: node(3),
        watchable: true,
    }
}

fn does(world: &World, actor: Actor, owner: u128, action: BrowserAction) -> Result<(), Refusal> {
    world
        .snapshot()
        .check_browser(actor, &browser(owner, false), action, now())
}

fn acts(
    world: &World,
    session_of: u128,
    browser_of: u128,
    lets_ai: bool,
) -> Result<Effect, Refusal> {
    world
        .snapshot()
        .browser_ai(&session(session_of), &browser(browser_of, lets_ai), now())
}

#[test]
fn a_browser_is_opened_by_its_owner_and_nobody_else() {
    let world = world();
    assert_eq!(does(&world, human(2), 2, BrowserAction::Open), Ok(()));
    // Not the project's owner, not someone with a browser of their own.
    for who in [1, 3, 4] {
        assert_eq!(
            does(&world, human(who), 2, BrowserAction::Open),
            Err(Refusal::NotBrowserOwner),
            "{who}"
        );
    }
    // Never an AI — its owner's either: that is `browser_ai`'s to say.
    for action in [
        BrowserAction::Open,
        BrowserAction::Stop,
        BrowserAction::Remove,
        BrowserAction::LetAi,
        BrowserAction::KeepAiOut,
        BrowserAction::Answer,
    ] {
        assert_eq!(does(&world, ai(2), 2, action), Err(Refusal::NotHuman));
    }
    // Only while allowed a browser on that machine.
    assert_eq!(
        does(&world, human(4), 4, BrowserAction::Open),
        Err(Refusal::NotAllowed {
            capability: BROWSER_USE,
            node: node(3)
        })
    );
    let mut elsewhere = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    elsewhere.grant(user(2), 0, VIEW, Effect::Allow);
    elsewhere.grant(user(2), 1, BROWSER_USE, Effect::Allow);
    assert!(does(&elsewhere, human(2), 2, BrowserAction::Open).is_err());
    // "Ask first" is not a way to use a browser.
    let mut asked = self::world();
    asked.grant(user(2), 3, BROWSER_USE, Effect::Approval);
    assert!(does(&asked, human(2), 2, BrowserAction::Open).is_err());
}

#[test]
fn it_is_stopped_and_removed_by_its_owner_and_by_who_manages_the_machine() {
    let world = world();
    for action in [BrowserAction::Stop, BrowserAction::Remove] {
        assert_eq!(does(&world, human(2), 2, action), Ok(()));
        assert_eq!(does(&world, human(1), 2, action), Ok(()));
        assert_eq!(
            does(&world, human(3), 2, action),
            Err(Refusal::NoGrantManage(node(3)))
        );
        // Its owner still, with nothing left: what is theirs is theirs to end.
        assert_eq!(does(&world, human(4), 4, action), Ok(()));
    }
    // Managing the project is not managing the machine.
    let mut beside = self::world();
    beside.grant(user(3), 1, GRANT_MANAGE, Effect::Allow);
    assert!(does(&beside, human(3), 2, BrowserAction::Stop).is_err());
}

#[test]
fn letting_sessions_in_is_the_owners_and_takes_the_capability() {
    let world = world();
    assert_eq!(does(&world, human(2), 2, BrowserAction::LetAi), Ok(()));
    assert_eq!(
        does(&world, human(3), 3, BrowserAction::LetAi),
        Err(Refusal::NotAllowed {
            capability: BROWSER_AI_CONTROL,
            node: node(3)
        })
    );
    for action in [
        BrowserAction::LetAi,
        BrowserAction::KeepAiOut,
        BrowserAction::Answer,
    ] {
        assert_eq!(
            does(&world, human(1), 2, action),
            Err(Refusal::NotBrowserOwner),
            "{action:?}"
        );
    }
    // Keeping them out again, and answering one that asked, take nothing.
    assert_eq!(does(&world, human(4), 4, BrowserAction::KeepAiOut), Ok(()));
    assert_eq!(does(&world, human(4), 4, BrowserAction::Answer), Ok(()));
}

#[test]
fn an_ai_acts_only_in_its_owners_browser_and_only_once_let_in() {
    let world = world();
    assert_eq!(acts(&world, 2, 2, true), Ok(Effect::Allow));
    assert_eq!(acts(&world, 2, 2, false), Err(Refusal::AiNotLetIn));
    // Someone else's session, whatever its owner is allowed.
    let mut wide = self::world();
    wide.grant(user(1), 0, BROWSER_USE, Effect::Allow);
    wide.grant(user(1), 0, BROWSER_AI_CONTROL, Effect::Allow);
    assert_eq!(acts(&wide, 1, 2, true), Err(Refusal::NotBrowserOwner));
    // An owner without the capability has an AI without it.
    assert_eq!(
        acts(&world, 3, 3, true),
        Err(Refusal::NotAllowed {
            capability: BROWSER_AI_CONTROL,
            node: node(2)
        })
    );
    // An owner who may no longer use a browser there: nor may their AI.
    let mut gone = self::world();
    gone.grant(user(2), 3, BROWSER_USE, Effect::Deny);
    assert_eq!(
        acts(&gone, 2, 2, true),
        Err(Refusal::NotAllowed {
            capability: BROWSER_USE,
            node: node(3)
        })
    );
}

#[test]
fn how_far_it_acts_is_the_strictest_of_where_the_session_is_and_where_the_browser_runs() {
    use AiPolicy::{Approval, Full, Off, Read};
    for (repository, machine, expected) in [
        (Full, Full, Some(Effect::Allow)),
        (Approval, Full, Some(Effect::Approval)),
        (Full, Approval, Some(Effect::Approval)),
        (Read, Full, None),
        (Full, Read, None),
        (Off, Full, None),
        (Full, Off, None),
    ] {
        let mut world = world();
        world.policy(2, repository);
        world.policy(3, machine);
        assert_eq!(
            acts(&world, 2, 2, true).ok(),
            expected,
            "{repository:?} {machine:?}"
        );
    }
    // The owner asked to ask first: their AI asks each time.
    let mut asked = world();
    asked.grant(user(2), 2, BROWSER_AI_CONTROL, Effect::Approval);
    assert_eq!(acts(&asked, 2, 2, true), Ok(Effect::Approval));
    // A limit on the AI itself narrows it.
    let mut limited = world();
    limited.grant(ai_of(2), 0, BROWSER_AI_CONTROL, Effect::Deny);
    assert!(acts(&limited, 2, 2, true).is_err());
    // An emergency stop, where the session is or where the browser runs.
    for halted in [1, 3] {
        let mut stopped = world();
        stopped.halt(halted);
        assert!(acts(&stopped, 2, 2, true).is_err(), "{halted}");
    }
}

const GRANTED: [&str; 4] = [VIEW, BROWSER_USE, BROWSER_AI_CONTROL, GRANT_MANAGE];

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

proptest! {
    /// Whatever is granted: nobody but its owner opens a browser or lets
    /// an AI into it; an AI acts only in its owner's, only once let in,
    /// never where its owner could not use a browser, and outright only
    /// where it is allowed outright at both ends.
    #[test]
    fn a_browser_stays_its_owners(
        grants in prop::collection::vec((1u128..=4, 0u128..=3, 0usize..GRANTED.len(), effects()), 0..24),
        on_repository in policies(),
        on_machine in policies(),
        actor in 1u128..=4,
        owner in 1u128..=4,
        session_of in 1u128..=4,
        lets_ai in any::<bool>(),
    ) {
        let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
        world.policy(0, AiPolicy::Full);
        world.policy(2, on_repository);
        world.policy(3, on_machine);
        for (who, at, capability, effect) in grants {
            let capability = GRANTED[capability];
            if capability == VIEW && effect == Effect::Approval {
                continue;
            }
            world.grant(user(who), at, capability, effect);
        }
        let snapshot = world.snapshot();
        let facts = browser(owner, lets_ai);
        for action in [
            BrowserAction::Open,
            BrowserAction::LetAi,
            BrowserAction::KeepAiOut,
            BrowserAction::Answer,
        ] {
            if snapshot.check_browser(human(actor), &facts, action, now()).is_ok() {
                prop_assert_eq!(actor, owner);
            }
        }
        let opens = snapshot.check_browser(human(owner), &facts, BrowserAction::Open, now()).is_ok();
        if snapshot.check_browser(human(owner), &facts, BrowserAction::LetAi, now()).is_ok() {
            prop_assert!(opens);
            prop_assert_eq!(world.effect(human(owner), 3, BROWSER_AI_CONTROL), Effect::Allow);
        }
        if let Ok(effect) = snapshot.browser_ai(&session(session_of), &facts, now()) {
            prop_assert_eq!(session_of, owner);
            prop_assert!(lets_ai);
            prop_assert!(opens);
            prop_assert_ne!(effect, Effect::Deny);
            let at_both = [2, 3].map(|node| world.effect(ai(owner), node, BROWSER_AI_CONTROL));
            prop_assert!(!at_both.contains(&Effect::Deny));
            prop_assert_eq!(
                effect == Effect::Allow,
                at_both == [Effect::Allow, Effect::Allow]
            );
        }
    }
}
