//!@ Returns idle guest memory to the host via a virtio memory balloon.
//!
//!@ The host only backs guest pages that the guest has touched, but it cannot tell when the guest is done with them.
//!@ So once the guest is idle, we "squeeze" it: inflate the balloon to discard free and cached pages, then deflate it right away.
//!@ The guest gets its full RAM size back, and the host backs those pages again only when the guest next touches them.
//!
//!@ The `vibe-memory` guest service (see `src/guest.sh`) sends a `MemoryReport` line every second over the third serial port.
//!@ When it receives a line, it compacts guest memory and flags its next report, so that the balloon can take contiguous pages.

use std::{
    io::{self, BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    sync::mpsc::{self, Receiver},
    thread,
};

use objc2_virtualization::{VZVirtioTraditionalMemoryBalloonDevice, VZVirtualMachine};

const BYTES_PER_MB: u64 = 1024 * 1024;
///@ Memory left available to the guest while the balloon is inflated.
const SQUEEZE_HEADROOM_BYTES: u64 = 512 * BYTES_PER_MB;
///@ Must exceed the headroom, otherwise what a squeeze leaves behind would trigger another one.
const MIN_RECLAIMABLE_BYTES: u64 = 1024 * BYTES_PER_MB;
const MAX_SQUEEZE_REPORTS: u32 = 60;
const IDLE_LOAD: f32 = 1.0;

pub struct MemoryReclaimer {
    ram_bytes: u64,
    guest: UnixStream,
    reports: Receiver<MemoryReport>,
    phase: Phase,
}

impl MemoryReclaimer {
    pub fn new(ram_bytes: u64, guest: UnixStream) -> io::Result<Self> {
        let (tx, reports) = mpsc::channel();
        let reader = BufReader::new(guest.try_clone()?);
        thread::spawn(move || {
            reader
                .lines()
                .map_while(Result::ok)
                .filter_map(|line| MemoryReport::parse(&line))
                .try_for_each(|report| tx.send(report))
        });
        Ok(Self {
            ram_bytes,
            guest,
            reports,
            phase: Phase::Watching { low_free: u64::MAX },
        })
    }

    ///@ Call regularly from the VM's dispatch queue.
    pub fn tick(&mut self, vm: &VZVirtualMachine) {
        for report in self.reports.try_iter() {
            let (phase, action) = self.phase.next(&report, self.ram_bytes);
            self.phase = phase;
            match action {
                Some(Action::Compact) => {
                    let _ = self.guest.write_all(b"compact\n");
                }
                Some(Action::SetMemorySize(bytes)) => set_balloon_target(vm, bytes),
                None => {}
            }
        }
    }
}

struct MemoryReport {
    free: u64,
    available: u64,
    load: f32,
    ///@ Whether the guest compacted its memory just before this report.
    compacted: bool,
}

impl MemoryReport {
    fn parse(line: &str) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let mut next_kb = || fields.next()?.parse::<u64>().ok()?.checked_mul(1024);
        Some(Self {
            free: next_kb()?,
            available: next_kb()?,
            load: fields.next()?.parse().ok()?,
            compacted: fields.next()? == "1",
        })
    }
}

enum Action {
    Compact,
    SetMemorySize(u64),
}

#[derive(Clone, Copy)]
enum Phase {
    ///@ `low_free` is the least free memory seen since the last squeeze, i.e., memory the guest has never touched.
    Watching { low_free: u64 },
    ///@ The balloon is inflating.
    Squeezing { reports_left: u32 },
    ///@ The balloon is deflating, so free memory rises until it is empty.
    Releasing { last_free: u64 },
}

impl Phase {
    fn next(self, report: &MemoryReport, ram_bytes: u64) -> (Self, Option<Action>) {
        let &MemoryReport {
            free,
            available,
            load,
            compacted,
        } = report;
        match self {
            Self::Watching { low_free } => {
                let low_free = low_free.min(free);
                let reclaimable = available.saturating_sub(low_free);
                if load >= IDLE_LOAD || reclaimable <= MIN_RECLAIMABLE_BYTES {
                    (Self::Watching { low_free }, None)
                } else if !compacted {
                    (Self::Watching { low_free }, Some(Action::Compact))
                } else {
                    let squeeze = available - SQUEEZE_HEADROOM_BYTES;
                    (
                        Self::Squeezing {
                            reports_left: MAX_SQUEEZE_REPORTS,
                        },
                        Some(Action::SetMemorySize(ram_bytes.saturating_sub(squeeze))),
                    )
                }
            }
            //@ Low available memory means that the balloon is full or that the guest needs memory; release in both cases.
            Self::Squeezing { reports_left } => {
                if reports_left == 0 || available < SQUEEZE_HEADROOM_BYTES * 5 / 4 {
                    (
                        Self::Releasing { last_free: free },
                        Some(Action::SetMemorySize(ram_bytes)),
                    )
                } else {
                    (
                        Self::Squeezing {
                            reports_left: reports_left - 1,
                        },
                        None,
                    )
                }
            }
            Self::Releasing { last_free } if free > last_free => {
                (Self::Releasing { last_free: free }, None)
            }
            Self::Releasing { .. } => (Self::Watching { low_free: free }, None),
        }
    }
}

fn set_balloon_target(vm: &VZVirtualMachine, bytes: u64) {
    unsafe {
        if let Some(balloon) = vm.memoryBalloonDevices().firstObject().and_then(|device| {
            device
                .downcast::<VZVirtioTraditionalMemoryBalloonDevice>()
                .ok()
        }) {
            balloon.setTargetVirtualMachineMemorySize(bytes);
        }
    }
}
