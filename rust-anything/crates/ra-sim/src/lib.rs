//! Linux-native simulator generating authentic `gwdrv.sys` IOCTL `0x00126006`
//! event batches so the entire `rust-anything` pipeline can be tested without Windows.

use ra_driver_proto::{
    decode_event_batch, pack_event_batch, EventRecord, HandshakeRequest, HandshakeResponse,
    SessionOptions, STATUS_MORE_ENTRIES, STATUS_PENDING,
};
use ra_models::{ProcessCreateEvent, ProcessExitEvent};

pub struct SimulatedDriver {
    next_session_id: u16,
    queue: Vec<EventRecord>,
}

impl Default for SimulatedDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl SimulatedDriver {
    pub fn new() -> Self {
        Self {
            next_session_id: 1,
            queue: Vec::new(),
        }
    }

    pub fn handshake(&mut self, req_bytes: &[u8]) -> Result<[u8; 28], ra_driver_proto::ProtoError> {
        let _req = HandshakeRequest::decode(req_bytes)?;
        let sid = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1);
        Ok(HandshakeResponse::new(sid).encode())
    }

    pub fn enqueue_process_create(&mut self, ev: ProcessCreateEvent) {
        self.queue.push(EventRecord::from_process_create(&ev));
    }

    pub fn enqueue_process_exit(&mut self, ev: ProcessExitEvent) {
        self.queue.push(EventRecord::from_process_exit(&ev));
    }

    pub fn read_events(&mut self, session_id: u32, max_buf: usize) -> (Vec<u8>, u32) {
        pack_event_batch(session_id, &mut self.queue, max_buf)
    }

    pub fn sample_session_options() -> SessionOptions {
        SessionOptions {
            mode: 2,
            flags: 0,
            max_queue_depth: 0,
        }
    }
}

/// Helper to assert end-to-end handshake + drain behavior.
pub fn drain_all(drv: &mut SimulatedDriver, session_id: u32, chunk: usize) -> Vec<EventRecord> {
    let mut out = Vec::new();
    loop {
        let (bytes, status) = drv.read_events(session_id, chunk);
        if status == STATUS_PENDING {
            break;
        }
        let batch = decode_event_batch(&bytes).expect("decode simulated batch");
        out.extend(batch.records);
        if status != STATUS_MORE_ENTRIES {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ra_alerts::AlertEngine;
    use ra_driver_proto::{EVENT_PROCESS_CREATE, EVENT_PROCESS_EXIT};
    use ra_models::{Direction, FlowRecord, Transport};

    #[test]
    fn end_to_end_simulated_driver_to_alert_engine() {
        let mut drv = SimulatedDriver::new();
        let req = HandshakeRequest {
            field_08: 1,
            field_10: 0,
            options: SimulatedDriver::sample_session_options(),
        };
        let resp_bytes = drv.handshake(&req.encode().unwrap()).unwrap();
        let resp = HandshakeResponse::decode(&resp_bytes).unwrap();
        assert_eq!(resp.version, 10);
        assert_eq!(resp.build, 10_011);

        drv.enqueue_process_create(ProcessCreateEvent {
            pid: 9001,
            flag_0: 1,
            flag_1: 1,
            parent_pid: 100,
            creator_pid: 100,
            image_path: r"C:\Program Files\App\demo.exe".into(),
            command_line: "demo.exe --run".into(),
        });
        drv.enqueue_process_exit(ProcessExitEvent { pid: 9001 });

        let recs = drain_all(&mut drv, resp.session_id, 4096);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].event_id, EVENT_PROCESS_CREATE);
        assert_eq!(recs[1].event_id, EVENT_PROCESS_EXIT);

        let mut engine = AlertEngine::new();
        let p = recs[0].to_process_create().unwrap();
        engine.on_process_create(p);
        let alerts = engine.on_flow(&FlowRecord {
            pid: 9001,
            local_ip: "127.0.0.1".into(),
            local_port: 12345,
            remote_ip: "1.1.1.1".into(),
            remote_port: 443,
            transport: Transport::Tcp,
            direction: Direction::Outbound,
            bytes_in: 128,
            bytes_out: 64,
            kernel_counted: false,
        });
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].event_id(), 1);
    }
}
