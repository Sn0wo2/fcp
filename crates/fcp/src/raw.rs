use std::{
    collections::HashMap,
    io,
    sync::{Arc, LazyLock, Weak},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::{
    outbound::Io,
    transport::{
        BoxDatagram, BoxStream, DatagramPipe, DatagramRecv, DatagramSend, DatagramShutdown,
    },
    utils::FORBIDDEN_CHARS,
};

static LISTENERS: LazyLock<Mutex<HashMap<String, Weak<mpsc::Sender<Io>>>>> =
    LazyLock::new(Mutex::default);

#[derive(Debug)]
pub struct Listener {
    name: String,
    sender: Arc<mpsc::Sender<Io>>,
    receiver: mpsc::Receiver<Io>,
}

impl Listener {
    pub fn bind(name: &str, capacity: usize) -> Result<Self> {
        ensure!(
            !name.is_empty() && !name.contains(FORBIDDEN_CHARS),
            "invalid raw endpoint name"
        );
        ensure!((1..=65536).contains(&capacity), "invalid raw capacity");
        let mut listeners = LISTENERS.lock();
        if listeners.get(name).and_then(Weak::upgrade).is_some() {
            bail!("raw endpoint {name} is already bound");
        }
        let (sender, receiver) = mpsc::channel(capacity);
        let sender = Arc::new(sender);
        listeners.insert(name.to_owned(), Arc::downgrade(&sender));
        drop(listeners);
        Ok(Self {
            name: name.to_owned(),
            sender,
            receiver,
        })
    }

    pub async fn accept(&mut self) -> Result<Io> {
        self.receiver.recv().await.context("raw listener stopped")
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let mut listeners = LISTENERS.lock();
        if listeners
            .get(&self.name)
            .is_some_and(|sender| sender.ptr_eq(&Arc::downgrade(&self.sender)))
        {
            listeners.remove(&self.name);
        }
    }
}

struct Datagram {
    sender: Option<mpsc::Sender<Vec<u8>>>,
    receiver: mpsc::Receiver<Vec<u8>>,
}

fn listener(name: &str) -> Result<Arc<mpsc::Sender<Io>>> {
    LISTENERS
        .lock()
        .get(name)
        .and_then(Weak::upgrade)
        .with_context(|| format!("raw endpoint {name} is not bound"))
}

impl DatagramPipe for Datagram {
    fn send(&mut self, data: Vec<u8>) -> DatagramSend<'_> {
        Box::pin(async move {
            self.sender
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "raw pipe closed"))?
                .send(data)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "raw peer closed"))
        })
    }

    fn recv(&mut self) -> DatagramRecv<'_> {
        Box::pin(async { Ok(self.receiver.recv().await) })
    }

    fn shutdown(&mut self) -> DatagramShutdown<'_> {
        self.sender.take();
        Box::pin(async { Ok(()) })
    }
}

pub async fn connect_stream(name: &str) -> Result<BoxStream> {
    let (local, remote) = tokio::io::duplex(256 * 1024);
    listener(name)?
        .send(Io::Stream(Box::new(remote)))
        .await
        .map_err(|_| anyhow!("raw listener stopped"))?;
    Ok(Box::new(local))
}

pub async fn connect_datagram(name: &str) -> Result<BoxDatagram> {
    let (local_sender, remote_receiver) = mpsc::channel(64);
    let (remote_sender, local_receiver) = mpsc::channel(64);
    listener(name)?
        .send(Io::Datagram(Box::new(Datagram {
            sender: Some(remote_sender),
            receiver: remote_receiver,
        })))
        .await
        .map_err(|_| anyhow!("raw listener stopped"))?;
    Ok(Box::new(Datagram {
        sender: Some(local_sender),
        receiver: local_receiver,
    }))
}
