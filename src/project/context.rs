use std::cell::RefCell;

thread_local! {
    static CURRENT: RefCell<String> = RefCell::new(super::DEFAULT_PROJECT.to_string());
}

pub fn current() -> String {
    CURRENT.with(|current| current.borrow().clone())
}

pub struct ProjectScope {
    previous: String,
}

impl ProjectScope {
    pub fn enter(project: Option<&str>) -> Self {
        let project = project
            .filter(|name| !name.is_empty())
            .unwrap_or(super::DEFAULT_PROJECT);
        let previous = CURRENT.with(|current| {
            let mut current = current.borrow_mut();
            std::mem::replace(&mut *current, project.to_string())
        });
        Self { previous }
    }
}

impl Drop for ProjectScope {
    fn drop(&mut self) {
        CURRENT.with(|current| {
            *current.borrow_mut() = std::mem::take(&mut self.previous);
        });
    }
}
