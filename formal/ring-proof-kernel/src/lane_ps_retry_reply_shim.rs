// Model tokens: the cell copies its payload but never interprets custody.
// Do not link the real IPC and HAL stacks into the host model-checker crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyCompletion {
    pub caller_task_id: u64,
    pub scheduling_context: Option<ContextCustody>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextCustody {
    pub slot: u64,
    pub generation: u64,
    pub owner: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    pub replier: u64,
    pub reply: u64,
    pub completion: ReplyCompletion,
}
