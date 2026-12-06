//! Sending requests on behalf of an MCP client.
//!
//! Scope and the project's MCP send policy are enforced by the
//! application layer. This module adds what only makes sense per MCP
//! session: a cap on how many requests one session may send and a
//! minimum gap between them, so a looping client cannot flood a target.

use std::time::{Duration, Instant};

use krypton_application::{ClientOptions, Krypton, SendRequest};
use krypton_domain::{Actor, ExchangeId, ExchangeRecord, JobRecord};
use tokio::runtime::Runtime;
use uuid::Uuid;

/// Most requests one MCP session may send.
pub const MAX_SENDS_PER_SESSION: u32 = 100;
/// Smallest gap between two sends from one session.
pub const MIN_SEND_INTERVAL: Duration = Duration::from_millis(250);

pub struct Sender {
    runtime: Option<Runtime>,
    /// Runs the jobs of approved plan steps in the background, so a tool
    /// call returns while they send. They stop when the session ends.
    jobs: Option<Runtime>,
    options: Option<ClientOptions>,
    sent: u32,
    last: Option<Instant>,
}

impl Sender {
    pub fn new() -> Self {
        Self {
            runtime: None,
            jobs: None,
            options: None,
            sent: 0,
            last: None,
        }
    }

    pub fn remaining(&self) -> u32 {
        MAX_SENDS_PER_SESSION - self.sent
    }

    /// Checks the quota and waits out the minimum interval. Started lazily
    /// so read-only sessions never build a runtime or TLS settings.
    fn admit(&mut self, app: &Krypton) -> Result<(&Runtime, &ClientOptions), String> {
        if self.sent >= MAX_SENDS_PER_SESSION {
            return Err(format!(
                "this MCP session has used its quota of {MAX_SENDS_PER_SESSION} requests; \
                 start a new session to send more"
            ));
        }
        if let Some(last) = self.last {
            let since = last.elapsed();
            if since < MIN_SEND_INTERVAL {
                std::thread::sleep(MIN_SEND_INTERVAL - since);
            }
        }
        if self.runtime.is_none() {
            self.runtime = Some(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("could not start the network runtime: {e}"))?,
            );
        }
        if self.options.is_none() {
            // The project's upstream proxy applies to MCP sends too.
            self.options = Some(app.client_options().map_err(|e| e.to_string())?);
        }
        match (&self.runtime, &self.options) {
            (Some(runtime), Some(options)) => Ok((runtime, options)),
            _ => Err("network runtime unavailable".into()),
        }
    }

    fn finish<T>(&mut self, result: Result<T, String>) -> Result<T, String> {
        self.last = Some(Instant::now());
        if result.is_ok() {
            self.sent += 1;
        }
        result
    }

    pub fn send(
        &mut self,
        app: &Krypton,
        actor: &Actor,
        request: SendRequest,
    ) -> Result<ExchangeRecord, String> {
        let (runtime, options) = self.admit(app)?;
        let result = runtime
            .block_on(app.send_request(actor, request, options))
            .map_err(|e| e.to_string());
        self.finish(result)
    }

    pub fn replay(
        &mut self,
        app: &Krypton,
        actor: &Actor,
        id: ExchangeId,
    ) -> Result<ExchangeRecord, String> {
        let (runtime, options) = self.admit(app)?;
        let result = runtime
            .block_on(app.replay(actor, id, options))
            .map_err(|e| e.to_string());
        self.finish(result)
    }

    /// Starts one step of an approved plan. The plan's budget, not this
    /// session's quota, limits what it sends.
    pub fn start_plan_step(
        &mut self,
        app: &Krypton,
        actor: &Actor,
        plan: Uuid,
        step: usize,
    ) -> Result<JobRecord, String> {
        if self.jobs.is_none() {
            self.jobs = Some(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .map_err(|e| format!("could not start the job runtime: {e}"))?,
            );
        }
        if self.options.is_none() {
            self.options = Some(app.client_options().map_err(|e| e.to_string())?);
        }
        let (Some(jobs), Some(options)) = (&self.jobs, &self.options) else {
            return Err("job runtime unavailable".into());
        };
        let job = app
            .run_plan_step(actor, plan, step, options.clone())
            .map_err(|e| e.to_string())?;
        let record = job.record().clone();
        jobs.spawn(async move {
            // The job's row records how it ended.
            let _ = job.run().await;
        });
        Ok(record)
    }
}
