// An offline TCP peer for the guest outside its driver domain. Only passt's
// host-loopback mapping can reach this listener from the guest.

const DVM_TCP_BENCH_BYTES: usize = 8 * 1024 * 1024;
const DVM_TCP_BENCH_CHUNK: usize = 64 * 1024;

struct DvmTcpBench {
    peer: (u16, u64),
    cancel: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}

impl DvmTcpBench {
    fn start(budget: Duration) -> Result<Self> {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .context("bind isolated DVM net benchmark peer")?;
        listener.set_nonblocking(true)?;
        let mut random = [0; 8];
        fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let cookie = u64::from_le_bytes(random).max(1);
        let peer = (listener.local_addr()?.port(), cookie);
        let cancel = Arc::new(AtomicBool::new(false));
        let canceled = Arc::clone(&cancel);
        let worker = thread::Builder::new()
            .name("kvm-dvm-net-bench".into())
            .spawn(move || {
                let deadline = Instant::now() + budget;
                let stream = loop {
                    if canceled.load(Ordering::Acquire) || Instant::now() >= deadline {
                        bail!("offline TCP benchmark peer did not accept a connection in time");
                    }
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            // timing(backoff): a private listener may be idle until netprobe launches.
                            thread::park_timeout(Duration::from_millis(5));
                        }
                        Err(e) => return Err(e).context("accept offline TCP benchmark peer"),
                    }
                };
                dvm_tcp_exchange(stream, cookie, deadline, &canceled)
            })?;
        Ok(Self {
            peer,
            cancel,
            worker: Some(worker),
        })
    }

    fn verify(mut self) -> Result<()> {
        self.worker
            .take()
            .context("missing offline TCP peer")?
            .join()
            .map_err(|_| anyhow::anyhow!("offline TCP benchmark peer panicked"))??;
        println!("xtask: DVM TCP peer verified {DVM_TCP_BENCH_BYTES} bytes in each direction");
        Ok(())
    }
}

impl Drop for DvmTcpBench {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.cancel.store(true, Ordering::Release);
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

fn dvm_tcp_pattern(offset: usize) -> u8 {
    (offset ^ (offset >> 8) ^ (offset >> 16) ^ (offset >> 24)) as u8
}

fn dvm_tcp_exchange(
    mut stream: std::net::TcpStream,
    cookie: u64,
    deadline: Instant,
    canceled: &AtomicBool,
) -> Result<()> {
    // A dead guest cannot hold a peer through an unbounded read/write or join.
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let budget = || {
        if canceled.load(Ordering::Acquire) || Instant::now() >= deadline {
            bail!("offline TCP benchmark peer exceeded its capture window");
        }
        Ok(())
    };
    let mut request = [0; 8];
    stream
        .read_exact(&mut request)
        .context("read offline TCP benchmark cookie")?;
    if u64::from_le_bytes(request) != cookie {
        bail!("offline TCP benchmark cookie mismatch");
    }
    let mut chunk = vec![0_u8; DVM_TCP_BENCH_CHUNK];
    for start in (0..DVM_TCP_BENCH_BYTES).step_by(chunk.len()) {
        budget()?;
        stream
            .read_exact(&mut chunk)
            .context("read offline TCP benchmark upload")?;
        if let Some(bad) = chunk
            .iter()
            .enumerate()
            .position(|(i, &byte)| byte != dvm_tcp_pattern(start + i))
        {
            bail!(
                "offline TCP benchmark upload differs at byte {}",
                start + bad
            );
        }
    }
    if stream.read(&mut request[..1]).context("read upload FIN")? != 0 {
        bail!("offline TCP benchmark upload exceeds its declared length");
    }
    stream
        .write_all(b"K")
        .context("acknowledge verified upload")?;
    for start in (0..DVM_TCP_BENCH_BYTES).step_by(chunk.len()) {
        budget()?;
        for (i, byte) in chunk.iter_mut().enumerate() {
            *byte = dvm_tcp_pattern(start + i);
        }
        stream
            .write_all(&chunk)
            .context("send offline TCP benchmark download")?;
    }
    stream
        .shutdown(std::net::Shutdown::Write)
        .context("send download FIN")
}

#[cfg(test)]
mod dvm_net_bench_tests {
    use super::*;

    #[test]
    fn offline_dvm_peer_requires_exact_upload_and_echoes_the_fixture() {
        let peer = DvmTcpBench::start(Duration::from_secs(8)).unwrap();
        let mut client =
            std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, peer.peer.0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let data = (0..DVM_TCP_BENCH_BYTES)
            .map(dvm_tcp_pattern)
            .collect::<Vec<_>>();
        client.write_all(&peer.peer.1.to_le_bytes()).unwrap();
        client.write_all(&data).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply.first(), Some(&b'K'));
        assert!(
            reply[1..] == data,
            "download differs from the fixed fixture"
        );
        peer.verify().unwrap();
    }
}
