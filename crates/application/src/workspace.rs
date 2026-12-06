//! The Repeater workspace: tabs, collections and each tab's send history
//! (ADR 0008).

use krypton_domain::{ExchangeId, ExchangeRecord, RepeaterCollection, RepeaterTab};
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::service::{AppError, Krypton};

/// Longest tab or collection name.
const MAX_NAME_CHARS: usize = 100;
/// Most sends returned for one tab.
const MAX_HISTORY: u32 = 200;

/// Everything the Repeater shows.
#[derive(Debug, Clone, Serialize)]
pub struct RepeaterWorkspace {
    pub collections: Vec<RepeaterCollection>,
    /// Open and saved tabs, in position order.
    pub tabs: Vec<RepeaterTab>,
}

/// What a new tab starts with.
#[derive(Debug, Clone, Default)]
pub struct NewTab {
    pub name: Option<String>,
    pub target: String,
    pub request: String,
    pub parent: Option<ExchangeId>,
}

fn check_name(name: &str) -> Result<String, AppError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(AppError::Invalid("a name cannot be empty".into()));
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(AppError::Invalid(format!(
            "names are limited to {MAX_NAME_CHARS} characters"
        )));
    }
    Ok(name.to_string())
}

/// A short default name from the request line, such as `POST /login`.
fn default_name(request: &str) -> String {
    let line = request.lines().next().unwrap_or_default();
    let mut words = line.split_whitespace();
    let name = match (words.next(), words.next()) {
        (Some(method), Some(target)) => {
            let path = target
                .find("://")
                .and_then(|i| target[i + 3..].find('/').map(|j| &target[i + 3 + j..]))
                .unwrap_or(target);
            let path = path.split('?').next().unwrap_or(path);
            format!("{method} {path}")
        }
        _ => "New request".to_string(),
    };
    name.chars().take(40).collect()
}

impl Krypton {
    pub fn repeater_workspace(&self) -> Result<RepeaterWorkspace, AppError> {
        Ok(RepeaterWorkspace {
            collections: self.store().repeater_collections()?,
            tabs: self.store().repeater_tabs()?,
        })
    }

    /// Opens a new tab at the end.
    pub fn new_repeater_tab(&self, new: NewTab) -> Result<RepeaterTab, AppError> {
        let name = match new.name {
            Some(name) => check_name(&name)?,
            None => default_name(&new.request),
        };
        let tab = RepeaterTab {
            id: Uuid::new_v4(),
            collection: None,
            name,
            target: new.target,
            request: new.request,
            raw: false,
            use_variables: true,
            parent: new.parent,
            open: true,
            position: self.store().next_repeater_position()?,
            updated_at: OffsetDateTime::now_utc(),
            role: None,
        };
        self.store().save_repeater_tab(&tab)?;
        Ok(tab)
    }

    /// Saves a tab's contents and options. The tab must exist, and so must
    /// the collection it is put in.
    pub fn save_repeater_tab(&self, mut tab: RepeaterTab) -> Result<RepeaterTab, AppError> {
        if self.store().repeater_tab(tab.id)?.is_none() {
            return Err(AppError::NotFound(format!(
                "no Repeater tab with id {}",
                tab.id
            )));
        }
        if let Some(collection) = tab.collection
            && !self
                .store()
                .repeater_collections()?
                .iter()
                .any(|c| c.id == collection)
        {
            return Err(AppError::NotFound(format!(
                "no collection with id {collection}"
            )));
        }
        tab.name = check_name(&tab.name)?;
        tab.updated_at = OffsetDateTime::now_utc();
        self.store().save_repeater_tab(&tab)?;
        Ok(tab)
    }

    /// Closes a tab. A tab saved in a collection is only hidden; any other
    /// tab is deleted, along with its send links (not its exchanges).
    pub fn close_repeater_tab(&self, id: Uuid) -> Result<(), AppError> {
        let mut tab = self.tab(id)?;
        if tab.collection.is_some() {
            tab.open = false;
            self.store().save_repeater_tab(&tab)?;
        } else {
            self.store().delete_repeater_tab(id)?;
        }
        Ok(())
    }

    /// Shows a saved tab again, at the end of the tab strip.
    pub fn open_repeater_tab(&self, id: Uuid) -> Result<RepeaterTab, AppError> {
        let mut tab = self.tab(id)?;
        if !tab.open {
            tab.open = true;
            tab.position = self.store().next_repeater_position()?;
            self.store().save_repeater_tab(&tab)?;
        }
        Ok(tab)
    }

    /// Deletes a tab whether or not it is in a collection.
    pub fn delete_repeater_tab(&self, id: Uuid) -> Result<(), AppError> {
        if !self.store().delete_repeater_tab(id)? {
            return Err(AppError::NotFound(format!("no Repeater tab with id {id}")));
        }
        Ok(())
    }

    /// Exchanges sent from a tab, newest first.
    pub fn repeater_history(&self, id: Uuid) -> Result<Vec<ExchangeRecord>, AppError> {
        self.tab(id)?;
        self.store()
            .repeater_sends(id, MAX_HISTORY)?
            .into_iter()
            .map(|exchange| self.exchange(exchange))
            .collect()
    }

    pub fn create_repeater_collection(&self, name: &str) -> Result<RepeaterCollection, AppError> {
        let name = check_name(name)?;
        let id = Uuid::new_v4();
        self.store().insert_repeater_collection(id, &name)?;
        self.store()
            .repeater_collections()?
            .into_iter()
            .find(|c| c.id == id)
            .ok_or_else(|| AppError::NotFound("collection vanished after saving".into()))
    }

    pub fn rename_repeater_collection(&self, id: Uuid, name: &str) -> Result<(), AppError> {
        if !self
            .store()
            .rename_repeater_collection(id, &check_name(name)?)?
        {
            return Err(AppError::NotFound(format!("no collection with id {id}")));
        }
        Ok(())
    }

    /// Deletes a collection and the tabs saved in it that are not open.
    pub fn delete_repeater_collection(&self, id: Uuid) -> Result<(), AppError> {
        if !self.store().delete_repeater_collection(id)? {
            return Err(AppError::NotFound(format!("no collection with id {id}")));
        }
        Ok(())
    }

    fn tab(&self, id: Uuid) -> Result<RepeaterTab, AppError> {
        self.store()
            .repeater_tab(id)?
            .ok_or_else(|| AppError::NotFound(format!("no Repeater tab with id {id}")))
    }
}

#[cfg(test)]
mod tests {
    use super::default_name;

    #[test]
    fn default_names_come_from_the_request_line() {
        assert_eq!(
            default_name("POST /login?next=/ HTTP/1.1\nHost: a\n\n"),
            "POST /login"
        );
        assert_eq!(
            default_name("GET http://shop.test/cart/7?x=1 HTTP/1.1\n"),
            "GET /cart/7"
        );
        assert_eq!(default_name(""), "New request");
        assert_eq!(default_name(&format!("GET /{}", "a".repeat(80))).len(), 40);
    }
}
