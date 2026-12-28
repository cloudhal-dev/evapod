//! Distance for a network that has none: forwarders that deliver everything late.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, TcpStream, UdpSocket,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::mpsc,
};

/// Passes items on after `delay`, in order.
async fn late<T>(mut from: mpsc::Receiver<(Instant, T)>, delay: Duration, to: mpsc::Sender<T>) {
    while let Some((arrived, item)) = from.recv().await {
        tokio::time::sleep_until((arrived + delay).into()).await;
        if to.send(item).await.is_err() {
            return;
        }
    }
}

/// How much is under way at once: enough for 100 MB/s over 200 ms.
const UNDER_WAY: usize = 16 * 1024;

fn delayed<T: Send + 'static>(delay: Duration) -> (mpsc::Sender<(Instant, T)>, mpsc::Receiver<T>) {
    let (input, waiting) = mpsc::channel(UNDER_WAY);
    let (ready, output) = mpsc::channel(64);
    tokio::spawn(late(waiting, delay, ready));
    (input, output)
}

pub async fn udp_delay(
    addr: &str,
    to: SocketAddr,
    delay: Duration,
    loss_percent: f64,
) -> anyhow::Result<()> {
    let socket = Arc::new(UdpSocket::bind(addr).await?);
    let mut peers: HashMap<SocketAddr, mpsc::Sender<(Instant, Vec<u8>)>> = HashMap::new();
    let mut buffer = vec![0; 65_536];
    let mut dice = Dice(1);
    loop {
        let (len, peer) = socket.recv_from(&mut buffer).await?;
        if dice.roll() < loss_percent {
            continue;
        }
        let forward = peers.entry(peer).or_insert_with(|| {
            let (input, output) = delayed(delay);
            tokio::spawn(udp_peer(
                socket.clone(),
                peer,
                to,
                output,
                delay,
                loss_percent,
            ));
            input
        });
        // A full queue drops the packet, as a router would.
        let _ = forward.try_send((Instant::now(), buffer[..len].to_vec()));
    }
}

async fn udp_peer(
    front: Arc<UdpSocket>,
    peer: SocketAddr,
    to: SocketAddr,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    delay: Duration,
    loss_percent: f64,
) -> anyhow::Result<()> {
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    back.connect(to).await?;
    let (input, mut answers) = delayed::<Vec<u8>>(delay);
    let reader = back.clone();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        let mut dice = Dice(2);
        while let Ok(len) = reader.recv(&mut buffer).await {
            if dice.roll() >= loss_percent {
                let _ = input.try_send((Instant::now(), buffer[..len].to_vec()));
            }
        }
    });
    loop {
        tokio::select! {
            Some(packet) = outgoing.recv() => { let _ = back.send(&packet).await; }
            Some(packet) = answers.recv() => { let _ = front.send_to(&packet, peer).await; }
            else => return Ok(()),
        }
    }
}

/// A small generator, so a run loses the same packets every time.
struct Dice(u64);

impl Dice {
    /// From 0 up to 100.
    fn roll(&mut self) -> f64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as f64 / (1u64 << 31) as f64 * 100.0
    }
}

pub async fn tcp_delay(addr: &str, to: SocketAddr, delay: Duration) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (front, _) = listener.accept().await?;
        tokio::spawn(async move {
            // The handshake of a real connection takes a round trip too.
            tokio::time::sleep(delay * 2).await;
            let back = TcpStream::connect(to).await?;
            front.set_nodelay(true)?;
            back.set_nodelay(true)?;
            let (front_read, front_write) = front.into_split();
            let (back_read, back_write) = back.into_split();
            tokio::spawn(one_way(front_read, back_write, delay));
            tokio::spawn(one_way(back_read, front_write, delay));
            anyhow::Ok(())
        });
    }
}

async fn one_way(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, delay: Duration) {
    let (input, mut output) = delayed::<Vec<u8>>(delay);
    tokio::spawn(async move {
        while let Some(chunk) = output.recv().await {
            if to.write_all(&chunk).await.is_err() {
                return;
            }
        }
        let _ = to.shutdown().await;
    });
    let mut buffer = vec![0; 16 * 1024];
    while let Ok(len @ 1..) = from.read(&mut buffer).await {
        if input
            .send((Instant::now(), buffer[..len].to_vec()))
            .await
            .is_err()
        {
            return;
        }
    }
}
