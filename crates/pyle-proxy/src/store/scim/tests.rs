use super::{ScimGroupPatchOp::*, ScimGroupRecord, ScimUserRecord};
use crate::store::Store;
use std::time::Duration;

#[tokio::test]
#[ignore = "requires an isolated PYLE_TEST_STORE_URL"]
async fn group_membership_is_atomic_and_reports_only_net_removals() {
    let store = Store::connect(
        &std::env::var("PYLE_TEST_STORE_URL").unwrap(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    for name in ["alice", "bob", "carol"] {
        store
            .scim_upsert_user(&ScimUserRecord {
                id: name.into(),
                username: name.into(),
                sub: name.into(),
                active: true,
                email: None,
                external_id: None,
            })
            .await
            .unwrap();
    }
    let mut group = ScimGroupRecord {
        id: "test".into(),
        external_id: None,
        display_name: "Testers".into(),
        members: vec!["bob".into(), "alice".into(), "bob".into()],
    };
    assert!(store.scim_upsert_group(&group).await.unwrap().is_empty());
    let (page, total) = store.scim_list_groups(Some("TESTERS"), 0, 1).await.unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].members, ["alice", "bob"]);

    let invalid = [Replace(vec![]), Add(vec!["unknown".into()])];
    assert!(store.scim_patch_group(&group.id, &invalid).await.is_err());
    let saved = store.scim_get_group(&group.id).await.unwrap().unwrap();
    assert_eq!(saved.members, page[0].members);

    let ops = [
        Remove(vec!["alice".into(), "bob".into()]),
        Add(vec!["bob".into(), "carol".into()]),
    ];
    let (saved, removed) = store
        .scim_patch_group(&group.id, &ops)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(removed, ["alice"]);
    assert_eq!(saved.members, ["bob", "carol"]);
    group.members = vec!["bob".into()];
    assert_eq!(store.scim_upsert_group(&group).await.unwrap(), ["carol"]);
    assert_eq!(
        store.scim_delete_group(&group.id).await.unwrap().unwrap(),
        ["bob"]
    );
    assert!(store.scim_get_group(&group.id).await.unwrap().is_none());
}
