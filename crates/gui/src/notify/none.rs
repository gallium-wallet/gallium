//! No notifications on this system yet.

use super::Answer;

pub const WHY_BLOCKED: &str = "";

pub enum System {}

impl System {
    pub fn new() -> Option<Self> {
        None
    }
    pub fn ask(&self) {
        match *self {}
    }
    pub fn check(&self) {
        match *self {}
    }
    pub fn show(&self, _id: &str, _title: &str, _body: &str) {
        match *self {}
    }
    pub fn answers(&self) -> Vec<Answer> {
        match *self {}
    }
}
