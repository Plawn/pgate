use proptest::prelude::*;
use pyle_common::{DatabaseName, GroupName, HostName, Identity, OsUser, RequestId, RoleName, Sub};
use pyle_policy::ssh::{SshDecision, SshPolicyRule, authorize};
use pyle_policy::{ActiveGrant, Decision, Evaluation, PolicyRule, RequestableRule, Rules};

proptest! {
    #[test]
    fn listing_and_decisions_share_one_snapshot(
        memberships in prop::collection::btree_set(0u8..5,0..=5),
        expiry in 98u64..=102,
        same_subject in any::<bool>(),
        name in "[a-z][a-z0-9_]{0,40}",
    ) {
        let db = DatabaseName::new(name.clone()).unwrap();
        prop_assert_eq!(DatabaseName::new(db.to_string()).unwrap(),db.clone());
        let identity=Identity::of("s","alice",memberships.iter().map(|g| format!("team-{g}")));
        let mut rules=Rules::default();
        for n in 0..3 {
            rules.rules.push(PolicyRule {
                group:GroupName::of(&format!("team-{n}")), database:db.clone(),
                roles:vec![RoleName::of(&format!("role-{n}"))],
            });
        }
        let elevated=RoleName::of("elevated");
        rules.requestable.push(RequestableRule {
            group:GroupName::of("team-3"),database:db.clone(),roles:vec![elevated.clone()],
            approvers:vec![GroupName::of("leads")],max_ttl_secs:60.try_into().unwrap(),
        });
        let grants=[ActiveGrant{id:RequestId::of("r1"),sub:Sub::of(if same_subject {"s"} else {"other"}),
            database:db.clone(),role:elevated.clone(),expires_at:expiry}];
        let view=Evaluation{rules:&rules,grants:&grants,now:100};
        let listed=view.accesses(&identity);
        let roles=listed.first().map(|a| a.roles.as_slice()).unwrap_or_default();
        prop_assert_eq!(roles.contains(&elevated),same_subject && expiry>100 && memberships.contains(&3));
        for role in ["role-0","role-1","role-2","elevated","unknown"] {
            let allowed=matches!(view.authorize(&identity,&name,role),Decision::Allow(_));
            prop_assert_eq!(allowed,roles.iter().any(|r| r==role));
            let guidance=view.explain_role(&identity, &name, role);
            prop_assert_eq!(matches!(guidance,pyle_policy::Guidance::Allow(_)),allowed);
            let requestable=listed.iter().flat_map(|a| &a.requestable).any(|r| r.role==role);
            let suggested=matches!(guidance,pyle_policy::Guidance::Request{..});
            prop_assert_eq!(suggested,requestable);
            let mut reversed=rules.clone();
            reversed.rules.reverse();
            let other=Evaluation{rules:&reversed,..view};
            prop_assert_eq!(allowed,matches!(other.authorize(&identity,&name,role),Decision::Allow(_)));
        }
        let empty=Evaluation{rules:&Rules::default(),..view};
        prop_assert!(empty.accesses(&identity).is_empty());
    }

    #[test]
    fn forwarding_does_not_transfer_between_logins(a in any::<bool>(), b in any::<bool>()) {
        let id=Identity::of("s","alice",["team"]);
        let rule=|login:&str,flag| SshPolicyRule{group:GroupName::of("team"),host:HostName::of("web"),
            logins:vec![OsUser::of(login)],allow_port_forwarding:flag};
        let rules=[rule("reader",a),rule("ops",b)];
        prop_assert_eq!(authorize(&rules,&id,"web",""),SshDecision::Deny);
        let list = pyle_policy::ssh::accesses(&rules, &[], &id);
        prop_assert_eq!(list.len(), 1);
        for (login,expected) in [("reader",a),("ops",b)] {
            let SshDecision::Allow(g)=authorize(&rules,&id,"web",login) else {panic!("held login")};
            prop_assert_eq!(g.allow_port_forwarding,expected);
            prop_assert_eq!(list[0].forwarding.contains(&g.login),expected);
        }
    }
}
