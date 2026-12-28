//! Notification formats and the two possible decisions. A button's title,
//! style and callback identifier are all selected by the same action.
use pyle_common::RequestId;
use serde::Serialize;

use super::{AccessRequest, WebhookFormat, text};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Approve,
    Deny,
}

impl Action {
    fn title(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::Deny => "Deny",
        }
    }

    fn slack(self, id: &RequestId) -> Button<'_> {
        let (style, action_id) = match self {
            Self::Approve => ("primary", "pyle_approve"),
            Self::Deny => ("danger", "pyle_deny"),
        };
        Button {
            r#type: "button",
            text: Text {
                r#type: "plain_text",
                text: self.title(),
            },
            style,
            action_id,
            value: id,
        }
    }

    fn teams(self, request_id: &RequestId) -> Submit<'_> {
        Submit {
            r#type: "Action.Submit",
            title: self.title(),
            data: Data {
                action: self,
                request_id,
            },
        }
    }
}

#[derive(Serialize)]
struct Text<T> {
    r#type: &'static str,
    text: T,
}

#[derive(Serialize)]
struct Button<'a> {
    r#type: &'static str,
    text: Text<&'static str>,
    style: &'static str,
    action_id: &'static str,
    value: &'a RequestId,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Block<'a> {
    Section { text: Text<String> },
    Actions { elements: [Button<'a>; 2] },
}

#[derive(Serialize)]
struct Submit<'a> {
    r#type: &'static str,
    title: &'static str,
    data: Data<'a>,
}

#[derive(Serialize)]
struct Data<'a> {
    action: Action,
    request_id: &'a RequestId,
}

#[derive(Serialize)]
struct Heading {
    r#type: &'static str,
    text: &'static str,
    weight: &'static str,
    size: &'static str,
}

#[derive(Serialize)]
struct Body {
    r#type: &'static str,
    text: String,
    wrap: bool,
}

#[derive(Serialize)]
struct Card<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    r#type: &'static str,
    version: &'static str,
    body: (Heading, Body),
    actions: [Submit<'a>; 2],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Attachment<'a> {
    content_type: &'static str,
    content: Card<'a>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Payload<'a> {
    Generic {
        text: String,
    },
    Slack {
        text: String,
        blocks: [Block<'a>; 2],
    },
    Teams {
        r#type: &'static str,
        attachments: [Attachment<'a>; 1],
    },
}

pub fn payload(request: &AccessRequest, format: WebhookFormat) -> impl Serialize + '_ {
    let summary = text(request);
    let actions = [Action::Approve, Action::Deny];
    match format {
        WebhookFormat::Generic => Payload::Generic { text: summary },
        WebhookFormat::SlackBlocks => Payload::Slack {
            text: summary.clone(),
            blocks: [
                Block::Section {
                    text: Text {
                        r#type: "mrkdwn",
                        text: summary,
                    },
                },
                Block::Actions {
                    elements: actions.map(|a| a.slack(&request.id)),
                },
            ],
        },
        WebhookFormat::TeamsAdaptiveCard => Payload::Teams {
            r#type: "message",
            attachments: [Attachment {
                content_type: "application/vnd.microsoft.card.adaptive",
                content: Card {
                    schema: "http://adaptivecards.io/schemas/adaptive-card.json",
                    r#type: "AdaptiveCard",
                    version: "1.4",
                    body: (
                        Heading {
                            r#type: "TextBlock",
                            text: "pyle Access Request",
                            weight: "Bolder",
                            size: "Medium",
                        },
                        Body {
                            r#type: "TextBlock",
                            text: summary,
                            wrap: true,
                        },
                    ),
                    actions: actions.map(|a| a.teams(&request.id)),
                },
            }],
        },
    }
}

#[cfg(test)]
#[test]
fn all_formats_keep_the_same_request_and_escape_mentions() {
    let request: AccessRequest = serde_json::from_str(
        r#"{
        "id":"req-1","sub":"s","username":"alice","database":"db","role":"reader",
        "groups":[],"reason":"test <!channel>","ttl_secs":60,"requested_at":1,"status":"pending"
    }"#,
    )
    .unwrap();
    let body = |format| serde_json::to_value(payload(&request, format)).unwrap();
    let generic = body(WebhookFormat::Generic);
    assert!(
        generic["text"]
            .as_str()
            .unwrap()
            .contains("&lt;!channel&gt;")
    );
    let slack = body(WebhookFormat::SlackBlocks);
    assert_eq!(slack["blocks"][0]["text"]["text"], generic["text"]);
    let buttons = &slack["blocks"][1]["elements"];
    assert_eq!(buttons[0]["action_id"], "pyle_approve");
    assert_eq!(buttons[1]["action_id"], "pyle_deny");
    assert_eq!(buttons[0]["value"], "req-1");
    let teams = body(WebhookFormat::TeamsAdaptiveCard);
    let card = &teams["attachments"][0]["content"];
    assert_eq!(card["body"][1]["text"], generic["text"]);
    assert_eq!(card["actions"][0]["data"]["action"], "approve");
    assert_eq!(card["actions"][1]["data"]["action"], "deny");
    assert_eq!(card["actions"][1]["data"]["request_id"], "req-1");
}
