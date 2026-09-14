//! This crate provides android auto functionality for devices wishing to comunicate using the android auto protocol.

#![deny(missing_docs)]
#![deny(clippy::missing_docs_in_private_items)]

use std::{
    collections::HashSet,
    io::{Cursor, Read, Write},
    sync::Arc,
};

mod cert;
mod ssl;
use ssl::*;

#[cfg(not(any(feature = "wireless", feature = "usb")))]
compile_error!("One of wireless or usb features must be enabled, both is also ok");

use ::protobuf::Message;
use Wifi::ChannelDescriptor;
#[cfg(feature = "wireless")]
use bluetooth_rust::{
    BluetoothRfcommConnectableAsyncTrait, BluetoothRfcommProfileAsyncTrait, BluetoothStream,
};
use futures::StreamExt;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::RwLockReadGuard,
};

mod avinput;
use avinput::*;
mod bluetooth;
use bluetooth::*;
mod common;
use common::*;
mod control;
use control::*;
mod input;
use input::*;
mod mediaaudio;
use mediaaudio::*;
mod mediastatus;
use mediastatus::*;
mod navigation;
use navigation::*;
mod sensor;
use sensor::*;
mod speechaudio;
use speechaudio::*;
mod sysaudio;
use sysaudio::*;
mod video;
use video::*;

#[cfg(feature = "usb")]
mod usb;

pub use protobuf;

/// Used to implement a future that never returns
pub struct Never<T>(std::marker::PhantomData<T>);

impl<T> Never<T> {
    /// Construct a new Self
    pub fn new() -> Self {
        Never(std::marker::PhantomData)
    }
}

impl<T> std::future::Future for Never<T> {
    type Output = T;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::task::Poll::Pending
    }
}

/// Errors that can occur when trying to receive frames
#[derive(Debug)]
pub enum FrameReceiptError {
    /// A timeout occurred when trying to receive the frame header
    TimeoutHeader,
    /// The connection was disconnected
    Disconnected,
    /// An unexpected error receiving the frame channel id
    UnexpectedDuringFrameChannel(std::io::Error),
    /// An unexpected error receiving the frame header
    UnexpectedDuringFrameHeader(std::io::Error),
    /// An unexpected error receiving the frame length
    UnexpectedDuringFrameLength(std::io::Error),
    /// An unexpected error receiving the frame contents
    UnexpectedDuringFrameContents(std::io::Error),
    /// An error occurred calling read_tls with the received frame payload
    TlsReadError(std::io::Error),
    /// An error occurred processing tls data received
    TlsProcessingError(rustls::Error),
}

/// An error that can occur when transmitting a frame
#[derive(Debug)]
pub enum FrameTransmissionError {
    /// A timeout occurred while transmitting
    Timeout,
    /// The connection was disconnected
    Disconnected,
    /// An unexpected error
    Unexpected(std::io::Error),
    /// An ssl specific error
    SslError(SslError),
}

impl From<SslError> for FrameTransmissionError {
    fn from(value: SslError) -> Self {
        Self::SslError(value)
    }
}

/// A sequence error in frames received
#[derive(Debug)]
pub enum FrameSequenceError {
    /// Video data was received with the video channel not being open
    VideoChannelNotOpen,
}

/// Errors that can occur when either sending or receiving frames
#[derive(Debug)]
pub enum FrameIoError {
    /// An error receiving a frame
    Rx(FrameReceiptError),
    /// An error sending a frame
    Tx(FrameTransmissionError),
    /// A shutdown was requested
    ShutdownRequested,
    /// The client has an incompatible version
    IncompatibleVersion(u16, u16),
    /// An error occurred during the ssl handshake
    SslHandshake(String),
    /// A logical error due to frames not being received in the expected order
    Sequence(FrameSequenceError),
    /// An error occurred opening the audio input channel
    AudioInputOpenError,
    /// An error occurred closing the audio input channel
    AudioInputCloseError,
}

/// Errors that can occur during communication with a client
#[derive(Debug)]
pub enum ClientError {
    /// The root certificate for the ssl communications was invalid
    InvalidRootCert,
    /// The client certificate was invalid
    InvalidClientCertificate,
    /// The client private key was invalid
    InvalidClientPrivateKey,
    /// A communication error
    IoError(FrameIoError),
    /// An ssl error
    SslError(tokio::sync::mpsc::error::SendError<ssl::SslThreadData>),
    /// The ssl worker thread exited with an error
    SslThreadExit(String),
}

impl From<tokio::sync::mpsc::error::SendError<ssl::SslThreadData>> for ClientError {
    fn from(value: tokio::sync::mpsc::error::SendError<ssl::SslThreadData>) -> Self {
        Self::SslError(value)
    }
}

impl From<tokio::sync::mpsc::error::SendError<ssl::SslThreadData>> for FrameIoError {
    fn from(value: tokio::sync::mpsc::error::SendError<ssl::SslThreadData>) -> Self {
        Self::SslHandshake(value.to_string())
    }
}

impl From<FrameTransmissionError> for FrameIoError {
    fn from(value: FrameTransmissionError) -> Self {
        Self::Tx(value)
    }
}

impl From<String> for FrameIoError {
    fn from(value: String) -> Self {
        FrameIoError::SslHandshake(value)
    }
}

impl From<FrameSequenceError> for FrameIoError {
    fn from(value: FrameSequenceError) -> Self {
        FrameIoError::Sequence(value)
    }
}

impl From<FrameIoError> for ClientError {
    fn from(value: FrameIoError) -> Self {
        ClientError::IoError(value)
    }
}

/// The list of channel handlers for the current android auto instance
static CHANNEL_HANDLERS: tokio::sync::RwLock<Vec<ChannelHandler>> =
    tokio::sync::RwLock::const_new(Vec::new());

/// The types of connections that can exist, exists to make it possible for the usb and wireless features to work with tokio::select macro
pub enum ConnectionType {
    /// The variant for usb connections
    #[cfg(feature = "usb")]
    Usb(usb::AndroidAutoUsb),
    /// The variant for wireless connections
    #[cfg(feature = "wireless")]
    Wireless(tokio::net::TcpStream),
}

impl ConnectionType {
    /// Run the connection
    async fn run<T: AndroidAutoMainTrait + ?Sized>(
        self,
        config: AndroidAutoConfiguration,
        main: &Box<T>,
    ) {
        match self {
            #[cfg(feature = "usb")]
            ConnectionType::Usb(a) => {
                let stream = a.into_split();
                // Wrap the raw USB endpoints so the exact bytes crossing the
                // bulk pipes are visible below the framing layer; this makes
                // transport-level handshake failures diagnosable.
                let reader = usb::LoggingIo::new(stream.0, "USB RX");
                let writer = usb::LoggingIo::new(stream.1, "USB TX");
                let _ = handle_client_generic(reader, writer, config, main).await;
            }
            #[cfg(feature = "wireless")]
            ConnectionType::Wireless(w) => {
                let stream = w.into_split();
                let a = handle_client_generic(stream.0, stream.1, config, main).await;
                tracing::debug!("Wireless client session ended: {:?}", a);
            }
        }
    }
}

/// The base trait for crate users to implement
#[async_trait::async_trait]
pub trait AndroidAutoMainTrait:
    AndroidAutoSensorTrait
    + AndroidAutoAudioOutputTrait
    + AndroidAutoInputChannelTrait
    + AndroidAutoAudioInputTrait
    + AndroidAutoVideoChannelTrait
    + Send
    + Sync
{
    /// Implement this to indicate that bluetooth hardware is possible, return None if bluetooth hardware is not present
    #[inline(always)]
    fn supports_bluetooth(&self) -> Option<&dyn AndroidAutoBluetoothTrait> {
        None
    }

    #[cfg(feature = "wireless")]
    /// Implement this to support wireless android auto communications
    #[inline(always)]
    fn supports_wireless(&self) -> Option<Arc<dyn AndroidAutoWirelessTrait>> {
        None
    }

    /// Implement this to support wired android auto communications
    #[inline(always)]
    fn supports_wired(&self) -> Option<Arc<dyn AndroidAutoWiredTrait>> {
        None
    }

    /// Implement this to support navigation
    fn supports_navigation(&self) -> Option<&dyn AndroidAutoNavigationTrait> {
        None
    }

    /// A method of receiving the ping times for the head unit
    async fn ping_time_microseconds(&self, micros: i64) {
        tracing::debug!("Ping response is {} microseconds", micros);
    }

    /// Metadata for the track currently playing on the android auto device
    async fn media_metadata(&self, _m: Wifi::MediaInfoChannelMetadataData) {}

    /// A playback state or progress update for the media currently playing
    async fn media_playback(&self, _m: Wifi::MediaInfoChannelPlaybackData) {}

    /// The android auto device just connected
    async fn connect(&self);

    /// The android auto device disconnected
    async fn disconnect(&self);

    /// Retrieve the receiver so that the user can send messages to the android auto compatible device or crate
    async fn get_receiver(&self)
    -> Option<tokio::sync::mpsc::Receiver<SendableAndroidAutoMessage>>;

    #[cfg(feature = "usb")]
    /// Run a single usb device for android auto
    async fn do_usb_iteration(
        &self,
        d: nusb::DeviceInfo,
        config: &AndroidAutoConfiguration,
        setup: &AndroidAutoSetup,
    ) -> Result<ConnectionType, ()> {
        let main = self;
        match d.open().await {
            Ok(d) => {
                let aoa = usb::get_aoa_protocol(&d).await;
                tracing::debug!("AOA is {:?}", aoa);
                if let Err(e) = usb::identify_accessory(&d).await {
                    tracing::error!("Failed to identify accessory: {e:?}");
                    return Err(());
                }
                if let Err(e) = usb::accessory_start(&d).await {
                    tracing::error!("Failed to start accessory: {e:?}");
                    return Err(());
                }
            }
            Err(e) => {
                tracing::error!("Failed to open android device {e}");
                return Err(());
            }
        }
        match tokio::time::timeout(
            std::time::Duration::from_millis(2000),
            usb::wait_for_accessory(),
        )
        .await
        {
            Ok(Ok(newdev)) => {
                // NOTE: We intentionally do NOT issue a USB device reset here.
                // A mid-setup reset is non-standard for Android Open Accessory
                // (aasdk/openauto never reset the accessory) and on stricter
                // xHCI controllers (e.g. the Tegra `70090000.xusb` on the
                // Switch) it leaves the AOA bulk pipe / data-toggle state
                // inconsistent. The phone then receives the version request but
                // rejects the session (replying with a 2-byte 0xffff control
                // frame) and the handshake never completes. Just drop this
                // handle; the accessory is already enumerated and ready to
                // claim below.
                drop(newdev);
            }
            Ok(Err(e)) => {
                tracing::error!("Failed to get accessory {e}");
                return Err(());
            }
            Err(_e) => {
                tracing::error!("Timeout get accessory");
                return Err(());
            }
        }
        match tokio::time::timeout(
            std::time::Duration::from_millis(2000),
            usb::wait_for_accessory(),
        )
        .await
        {
            Ok(Ok(newdev)) => {
                tracing::debug!("AOA accessory device enumerated: {:?}", newdev);
                let aoa = usb::claim_aoa_interface(&newdev).await;
                let aauto = usb::AndroidAutoUsb::new(aoa);
                if let Some(aauto) = aauto {
                    return Ok(ConnectionType::Usb(aauto));
                } else {
                    Err(())
                }
            }
            Ok(Err(e)) => {
                tracing::error!("Failed to get accessory 2 {e}");
                Err(())
            }
            Err(_e) => {
                tracing::error!("Timeout get accessory 2");
                return Err(());
            }
        }
    }

    /// Does a usb run
    async fn usb_run(
        &self,
        config: &AndroidAutoConfiguration,
        setup: &AndroidAutoSetup,
    ) -> (ConnectionType, AsyncFn, AsyncFn) {
        #[cfg(feature = "usb")]
        {
            if self.supports_wired().is_some() {
                if let Ok(mut watcher) = nusb::watch_devices() {
                    use futures::StreamExt;
                    tracing::debug!("Looking for usb devices");
                    // If we are inheriting a phone that is still in AOA accessory
                    // mode from a previous run (e.g. after a UI crash/restart
                    // without a physical replug), it holds a stale Android Auto
                    // session that will deadlock the fresh TLS handshake. Reset
                    // it first so the phone restarts Android Auto cleanly. Opt-in
                    // via config so controllers that misbehave on reset can skip
                    // it.
                    if config.reset_stale_accessory && usb::reset_stale_accessories().await {
                        // Give the bus a moment to re-enumerate the device before
                        // the scan below picks it up.
                        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    }
                    let looper = async |watcher: &mut nusb::hotplug::HotplugWatch| {
                        loop {
                            if let Some(dev) = watcher.next().await {
                                use nusb::hotplug::HotplugEvent;
                                if let HotplugEvent::Connected(di) = dev {
                                    if usb::is_android_device(&di) {
                                        tracing::info!("Hotplug device {:?}", di);
                                        tokio::time::sleep(std::time::Duration::from_millis(500))
                                            .await;
                                        break di;
                                    }
                                }
                            }
                        }
                    };
                    if let Ok(devs) = nusb::list_devices().await {
                        let mut start_device = None;
                        for dev in devs {
                            if usb::is_android_device(&dev) {
                                start_device = Some(dev);
                            }
                        }
                        let d = if let Some(d) = start_device {
                            tracing::info!("Startup device {:?}", d);
                            d
                        } else {
                            looper(&mut watcher).await
                        };
                        let a = self.do_usb_iteration(d.clone(), config, setup).await;
                        if let Ok(a) = a {
                            let disconnect = make_disconnect_watcher(d);
                            let kill: AsyncFn = Box::new(move || Box::pin(async move {}));
                            return (a, disconnect, kill);
                        }
                        loop {
                            let b = looper(&mut watcher).await;
                            let a = self.do_usb_iteration(b.clone(), config, setup).await;
                            if let Ok(a) = a {
                                let disconnect = make_disconnect_watcher(b);
                                let kill: AsyncFn = Box::new(move || Box::pin(async move {}));
                                return (a, disconnect, kill);
                            }
                        }
                    } else {
                        Never::new().await
                    }
                } else {
                    Never::new().await
                }
            } else {
                Never::new().await
            }
        }
        #[cfg(not(feature = "usb"))]
        {
            Never::new().await
        }
    }

    /// does a wifi run
    async fn wifi_run(
        &self,
        config: &AndroidAutoConfiguration,
        setup: &AndroidAutoSetup,
    ) -> (ConnectionType, AsyncFn, AsyncFn) {
        #[cfg(feature = "wireless")]
        {
            if let Some(wireless) = self.supports_wireless() {
                let psettings = bluetooth_rust::BluetoothRfcommProfileSettings {
                    uuid: bluetooth_rust::BluetoothUuid::AndroidAuto
                        .as_str()
                        .to_string(),
                    name: Some("Android Auto Bluetooth Service".to_string()),
                    service_uuid: Some(
                        bluetooth_rust::BluetoothUuid::AndroidAuto
                            .as_str()
                            .to_string(),
                    ),
                    channel: Some(22),
                    psm: None,
                    authenticate: Some(true),
                    authorize: Some(true),
                    auto_connect: Some(true),
                    sdp_record: None,
                    sdp_version: None,
                    sdp_features: None,
                };

                if let Ok(profile) = wireless.setup_bluetooth_profile(&psettings).await {
                    tracing::debug!("Bluetooth RFCOMM profile registered");
                    let wireless2 = wireless.clone();
                    let kill = tokio::sync::oneshot::channel::<()>();
                    tokio::spawn(async move {
                        tokio::select! {
                            e = bluetooth_service(profile, wireless2) => {
                                tracing::warn!("Android auto bluetooth service stopped: {:?}", e);
                                e
                            }
                            _ = kill.1 => {
                                tracing::debug!("Kill bluetooth service");
                                Ok(())
                            }
                        }
                    });
                    loop {
                        let e = wifi_service(wireless.clone()).await;
                        if let Ok(e) = e {
                            let disconnect: AsyncFn =
                                Box::new(move || Box::pin(async move { Never::new().await }));
                            let kill2: AsyncFn = Box::new(move || {
                                Box::pin(async move {
                                    kill.0.send(());
                                })
                            });
                            return (e, disconnect, kill2);
                        }
                    }
                } else {
                    Never::new().await
                }
            } else {
                Never::new().await
            }
        }
        #[cfg(not(feature = "wireless"))]
        {
            Never::new().await
        }
    }

    /// Runs the android auto server
    async fn run(
        self: Box<Self>,
        config: AndroidAutoConfiguration,
        js: &mut tokio::task::JoinSet<Result<(), String>>,
        setup: &AndroidAutoSetup,
    ) -> Result<(), String> {
        tracing::info!("Running android auto server");

        let (d, abort, kill) = tokio::select! {
            a = self.usb_run(&config, setup) => {
                tracing::debug!("USB transport ready");
                a
            }
            b = self.wifi_run(&config, setup) => {
                tracing::debug!("Wi-Fi transport ready");
                b
            }
        };

        self.connect().await;
        tokio::select! {
            a = d.run(config, &self) => {
                tracing::info!("Android Auto session ended: {:?}", a);
            }
            b = abort() => {
                tracing::debug!("Android Auto session aborted: {:?}", b);
            }
        }
        kill().await;
        self.disconnect().await;

        Ok(())
    }
}

/// this trait is implemented by users that support wired (usb) android auto
#[async_trait::async_trait]
pub trait AndroidAutoWiredTrait: AndroidAutoMainTrait {}

/// this trait is implemented by users that support bluetooth and wifi (both are required for wireless android auto)
#[cfg(feature = "wireless")]
#[async_trait::async_trait]
pub trait AndroidAutoWirelessTrait: AndroidAutoMainTrait {
    /// The function to setup the android auto profile
    async fn setup_bluetooth_profile(
        &self,
        suggestions: &bluetooth_rust::BluetoothRfcommProfileSettings,
    ) -> Result<bluetooth_rust::BluetoothRfcommProfileAsync, String>;

    /// Returns wifi details
    fn get_wifi_details(&self) -> NetworkInformation;
}

/// This trait is implemented by users that support navigation indicators
#[async_trait::async_trait]
pub trait AndroidAutoSensorTrait {
    /// Returns the types of sensors supported
    fn get_supported_sensors(&self) -> &SensorInformation;
    /// Start the indicated sensor
    async fn start_sensor(&self, stype: Wifi::sensor_type::Enum) -> Result<(), ()>;
}

/// This trait is implemented by users that support navigation indicators
#[async_trait::async_trait]
pub trait AndroidAutoNavigationTrait: AndroidAutoMainTrait {
    /// A turn indication update
    async fn turn_indication(&self, m: Wifi::NavigationTurnEvent);
    /// A distance indication update
    async fn distance_indication(&self, m: Wifi::NavigationDistanceEvent);
    /// A status update
    async fn nagivation_status(&self, m: Wifi::NavigationStatus);
}

/// This trait is implemented by users wishing to display a video stream from an android auto (phone probably).
#[async_trait::async_trait]
pub trait AndroidAutoVideoChannelTrait {
    /// Parse a chunk of h264 video data
    async fn receive_video(&self, data: Vec<u8>, timestamp: Option<u64>);
    /// Setup the video device to receive h264 video, if anything is required. Return Ok(()) if setup was good, Err(()) if it was not good
    async fn setup_video(&self) -> Result<(), ()>;
    /// Tear down the video receiver, may be called without the setup having been called
    async fn teardown_video(&self);
    /// Wait for the video to be in focus
    async fn wait_for_focus(&self);
    /// Set the focus of the video stream to be as requested
    async fn set_focus(&self, focus: bool);
    /// Retrieve the video configuration for the channel
    fn retrieve_video_configuration(&self) -> &VideoConfiguration;
}

/// The types of audio channels that can exist
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub enum AudioChannelType {
    /// Media audio
    Media,
    /// System audio
    System,
    /// Speech audio
    Speech,
}

/// This trait is implemented by users that have audio output capabilities
#[async_trait::async_trait]
pub trait AndroidAutoAudioOutputTrait {
    /// Opens the specified channel
    async fn open_output_channel(&self, t: AudioChannelType) -> Result<(), ()>;
    /// Closes the specified channel
    async fn close_output_channel(&self, t: AudioChannelType) -> Result<(), ()>;
    /// Receive a chunk of audio data for the specified channel
    async fn receive_output_audio(&self, t: AudioChannelType, data: Vec<u8>);
    /// The specified audio channel will start
    async fn start_output_audio(&self, t: AudioChannelType);
    /// The specified audio channel will stop
    async fn stop_output_audio(&self, t: AudioChannelType);
}

/// This trait is implemented by users that have audio input capabilities
#[async_trait::async_trait]
pub trait AndroidAutoAudioInputTrait {
    /// Opens the channel
    async fn open_input_channel(&self) -> Result<(), ()>;
    /// Closes the channel
    async fn close_input_channel(&self) -> Result<(), ()>;
    /// The audio channel will start
    async fn start_input_audio(&self);
    /// The audio channel will stop
    async fn stop_input_audio(&self);
    /// The ack for the audio data
    async fn audio_input_ack(&self, chan: u8, ack: AVMediaAckIndication);
}

/// The configuration for an input channel
#[derive(Clone)]
pub struct InputConfiguration {
    /// The supported keycodes
    pub keycodes: Vec<u32>,
    /// The touchscreen width and height
    pub touchscreen: Option<(u16, u16)>,
}

/// This trait is implemented by users that have inputs for their head unit
#[async_trait::async_trait]
pub trait AndroidAutoInputChannelTrait {
    /// A binding request for the specified keycode, generally the same code reported in `AndroidAutoConfig::keycodes_supported`
    async fn binding_request(&self, code: u32) -> Result<(), ()>;
    /// Retrieve the input configuration
    fn retrieve_input_configuration(&self) -> &InputConfiguration;
}

/// A trait that is implemented for users that somehow support bluetooth for their hardware
#[async_trait::async_trait]
pub trait AndroidAutoBluetoothTrait: AndroidAutoMainTrait {
    /// Do something
    async fn do_stuff(&self);
    /// Get the configuration
    fn get_config(&self) -> &BluetoothInformation;
}

#[allow(missing_docs)]
#[allow(clippy::missing_docs_in_private_items)]
mod protobufmod {
    include!(concat!(env!("OUT_DIR"), "/protobuf/mod.rs"));
}
pub use protobufmod::*;

/// The android auto version supported
const VERSION: (u16, u16) = (1, 1);

/// The types of messages that can be sent over the android auto link
pub enum AndroidAutoMessage {
    /// An input message
    Input(Wifi::InputEventIndication),
    /// An audio packet message, optional timestamp (microseconds since UNIX_EPOCH) and data
    Audio(Option<u64>, Vec<u8>),
    /// A sensor event message
    Sensor(Wifi::SensorEventIndication),
    /// A proactive video focus indication from the head unit (e.g. asking to
    /// bring Android Auto back to the foreground after an "Exit" intent). The
    /// head unit signals focus changes to the phone with this message, setting
    /// `unrequested = true` when it initiates the change itself.
    VideoFocusIndication(Wifi::VideoFocusIndication),
    /// An other message
    Other,
}

/// The type of channel being sent in a sendable message
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum SendableChannelType {
    /// The input channel
    Input,
    /// The audio input channel
    AudioInput,
    /// The sensor channel
    Sensor,
    /// The video channel
    Video,
    /// Other channel type
    Other,
}

/// The sendable form of an `AndroidAutoMessage`
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SendableAndroidAutoMessage {
    /// The channel id to send the message to
    channel: SendableChannelType,
    /// The message body to send
    data: Vec<u8>,
}

impl SendableAndroidAutoMessage {
    /// Convert Self into an `AndroidAutoFrame``
    async fn into_frame(self) -> Option<AndroidAutoFrame> {
        let mut chan = None;
        let chans = CHANNEL_HANDLERS.read().await;
        for (i, c) in chans.iter().enumerate() {
            match self.channel {
                SendableChannelType::Sensor => {
                    if let ChannelHandler::Sensor(_) = c {
                        chan = Some(i as u8);
                        break;
                    }
                }
                SendableChannelType::AudioInput => {
                    if let ChannelHandler::AvInput(_) = c {
                        chan = Some(i as u8);
                        break;
                    }
                }
                SendableChannelType::Input => {
                    if let ChannelHandler::Input(_) = c {
                        chan = Some(i as u8);
                        break;
                    }
                }
                SendableChannelType::Video => {
                    if let ChannelHandler::Video(_) = c {
                        chan = Some(i as u8);
                        break;
                    }
                }
                SendableChannelType::Other => {
                    todo!();
                }
            }
        }
        let chan = chan?;
        Some(AndroidAutoFrame {
            header: FrameHeader {
                channel_id: chan,
                frame: FrameHeaderContents::new(true, FrameHeaderType::Single, false),
            },
            data: self.data,
        })
    }
}

/// A message sent from an app user to this crate
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum AndroidAutoChannelMessageFromApp {
    /// A message that needs to be forwarded to the android auto device
    MessageToPhone(SendableAndroidAutoMessage),
}

impl AndroidAutoMessage {
    /// Convert the message to something that can be sent, if possible
    pub fn sendable(self) -> SendableAndroidAutoMessage {
        match self {
            Self::Sensor(m) => {
                let mut data = m.write_to_bytes().unwrap();
                let t = Wifi::sensor_channel_message::Enum::SENSOR_EVENT_INDICATION as u16;
                let t = t.to_be_bytes();
                let mut m = Vec::new();
                m.push(t[0]);
                m.push(t[1]);
                m.append(&mut data);
                SendableAndroidAutoMessage {
                    channel: SendableChannelType::Sensor,
                    data: m,
                }
            }
            Self::Input(m) => {
                let mut data = m.write_to_bytes().unwrap();
                let t = Wifi::input_channel_message::Enum::INPUT_EVENT_INDICATION as u16;
                let t = t.to_be_bytes();
                let mut m = Vec::new();
                m.push(t[0]);
                m.push(t[1]);
                m.append(&mut data);
                SendableAndroidAutoMessage {
                    channel: SendableChannelType::Input,
                    data: m,
                }
            }
            Self::Audio(_timestamp, mut data) => {
                let t = Wifi::avchannel_message::Enum::AV_MEDIA_WITH_TIMESTAMP_INDICATION as u16;
                let t = t.to_be_bytes();
                let mut m = Vec::new();
                m.push(t[0]);
                m.push(t[1]);
                m.append(&mut data);
                SendableAndroidAutoMessage {
                    channel: SendableChannelType::AudioInput,
                    data: m,
                }
            }
            Self::VideoFocusIndication(m) => {
                let mut data = m.write_to_bytes().unwrap();
                let t = Wifi::avchannel_message::Enum::VIDEO_FOCUS_INDICATION as u16;
                let t = t.to_be_bytes();
                let mut m = Vec::new();
                m.push(t[0]);
                m.push(t[1]);
                m.append(&mut data);
                SendableAndroidAutoMessage {
                    channel: SendableChannelType::Video,
                    data: m,
                }
            }
            Self::Other => todo!(),
        }
    }
}

/// A message sent or received in the android auto protocol
#[cfg(feature = "wireless")]
struct AndroidAutoRawBluetoothMessage {
    /// The message type
    t: u16,
    /// The message contained in the message
    message: Vec<u8>,
}

/// The sensor information supported by the user for android auto
#[derive(Clone)]
pub struct SensorInformation {
    /// The sensor types supported
    pub sensors: HashSet<Wifi::sensor_type::Enum>,
}

/// The wireless network information to relay to the compatible android auto device
#[derive(Clone, Debug)]
pub struct NetworkInformation {
    /// The ssid of the wireless network
    pub ssid: String,
    /// The password for the wireless network
    pub psk: String,
    /// Unsure, probably the mac address of the android auto host
    pub mac_addr: String,
    /// The ip address of the android auto host
    pub ip: String,
    /// The port that the android auto host should listen on
    pub port: u16,
    /// The security mode for the wireless network
    pub security_mode: Bluetooth::SecurityMode,
    /// The access point type of the wireless network
    pub ap_type: Bluetooth::AccessPointType,
}

/// Information about the head unit that will be providing android auto services for compatible devices
#[derive(Clone)]
pub struct HeadUnitInfo {
    /// The name of the head unit
    pub name: String,
    /// The model of the vehicle
    pub car_model: String,
    /// The year of the vehicle
    pub car_year: String,
    /// The serial number of the vehicle
    pub car_serial: String,
    /// True when the vehicle is a left hand drive, false when a right hand drive
    pub left_hand: bool,
    /// The manufacturer of the head unit
    pub head_manufacturer: String,
    /// The model of the head unit
    pub head_model: String,
    /// The software build for the head unit
    pub sw_build: String,
    /// The software version for the head unit
    pub sw_version: String,
    /// Does the head unit support native media during vr
    pub native_media: bool,
    /// Should the clock be hidden?
    pub hide_clock: Option<bool>,
}

/// The required bluetooth information
#[derive(Clone)]
pub struct BluetoothInformation {
    /// The mac address of the bluetooth adapter
    pub address: String,
}

/// The configuration data for the video stream of android auto
#[derive(Clone)]
pub struct VideoConfiguration {
    /// Defines the desired resolution for the video stream
    pub resolution: Wifi::video_resolution::Enum,
    /// The fps for the video stream
    pub fps: Wifi::video_fps::Enum,
    /// The dots per inch of the display
    pub dpi: u16,
    /// Horizontal margin (in pixels) subtracted from the base resolution so the
    /// active picture matches the head unit's aspect ratio.
    pub margin_width: u16,
    /// Vertical margin (in pixels) subtracted from the base resolution so the
    /// active picture matches the head unit's aspect ratio.
    pub margin_height: u16,
}

/// Provides basic configuration elements for setting up an android auto head unit
#[derive(Clone)]
pub struct AndroidAutoConfiguration {
    /// The head unit information
    pub unit: HeadUnitInfo,
    /// The android auto client certificate and private key in pem format (only if a custom one is desired)
    pub custom_certificate: Option<(Vec<u8>, Vec<u8>)>,
    /// When true, a USB device found already in AOA accessory mode at startup is
    /// reset (re-enumerated) before connecting, forcing the phone to drop any
    /// stale Android Auto session inherited from a previous head-unit run (e.g.
    /// after a UI crash/restart without a physical replug). This is the
    /// programmatic equivalent of unplugging and replugging the cable.
    ///
    /// Leave this disabled on stricter xHCI controllers (notably the Tegra
    /// `70090000.xusb` on the Nintendo Switch) where a reset corrupts the AOA
    /// bulk pipe / data-toggle state and breaks the handshake.
    pub reset_stale_accessory: bool,
}

/// The channel identifier for channels in the android auto protocol
type ChannelId = u8;

/// Specifies the type of frame header, whether the data of a packet is contained in a single frame, or if it was too large and broken up into multiple frames for transmission.
#[derive(Debug, PartialEq)]
#[repr(u8)]
pub enum FrameHeaderType {
    /// This frame is neither the first or the last of a multi-frame packet
    Middle = 0,
    /// This is the first frame of a multi-frame packet
    First = 1,
    /// This is the last frame of a multi-frame packet
    Last = 2,
    /// The packet is contained in a single frame
    Single = 3,
}

impl From<u8> for FrameHeaderType {
    fn from(value: u8) -> Self {
        match value & 3 {
            0 => FrameHeaderType::Middle,
            1 => FrameHeaderType::First,
            2 => FrameHeaderType::Last,
            _ => FrameHeaderType::Single,
        }
    }
}

impl From<FrameHeaderType> for u8 {
    fn from(value: FrameHeaderType) -> Self {
        value as u8
    }
}

#[allow(missing_docs)]
/// The frame header module, because bitfield new does not make documentation yet.
mod frame_header {
    bitfield::bitfield! {
        #[derive(Copy, Clone)]
        pub struct FrameHeaderContents(u8);
        impl Debug;
        impl new;
        u8;
        /// True indicates the frame is encrypted
        pub get_encryption, set_encryption: 3;
        /// The frame header type
        pub from into super::FrameHeaderType, get_frame_type, set_frame_type: 1, 0;
        /// True when frame is for control, false when specific
        pub get_control, set_control: 2;
    }
}
use frame_header::FrameHeaderContents;

#[cfg(feature = "wireless")]
use crate::Bluetooth::Status;
use crate::protobufmod::Wifi::AVMediaAckIndication;

/// Represents the header of a frame sent to the android auto client
#[derive(Copy, Clone, Debug)]
struct FrameHeader {
    /// The channelid that this frame is intended for
    channel_id: ChannelId,
    /// The contents of the frame header
    frame: FrameHeaderContents,
}

impl FrameHeader {
    /// Add self to the given buffer to build part of a complete frame
    pub fn add_to(&self, buf: &mut Vec<u8>) {
        buf.push(self.channel_id);
        buf.push(self.frame.0);
    }
}

/// Responsible for receiving frame headers in the the android auto protocol.
struct FrameHeaderReceiver {
    /// The channel id received for a frame header, if one has been received.
    channel_id: Option<ChannelId>,
}

impl FrameHeaderReceiver {
    /// Construct a new self
    pub fn new() -> Self {
        Self { channel_id: None }
    }

    /// Read a frame header from the compatible android auto device
    /// Returns Ok(Some(p)) when a full frame header is actually received.
    pub async fn read<T: AsyncRead + Unpin>(
        &mut self,
        stream: &mut T,
    ) -> Result<Option<FrameHeader>, FrameReceiptError> {
        if self.channel_id.is_none() {
            let mut b = [0u8];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::TimedOut => FrameReceiptError::TimeoutHeader,
                    std::io::ErrorKind::UnexpectedEof => FrameReceiptError::Disconnected,
                    _ => FrameReceiptError::UnexpectedDuringFrameChannel(e),
                })?;
            self.channel_id = ChannelId::try_from(b[0]).ok();
        }
        if let Some(channel_id) = &self.channel_id {
            let mut b = [0u8];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::TimedOut => FrameReceiptError::TimeoutHeader,
                    std::io::ErrorKind::UnexpectedEof => FrameReceiptError::Disconnected,
                    _ => FrameReceiptError::UnexpectedDuringFrameHeader(e),
                })?;
            let mut a = FrameHeaderContents::new(false, FrameHeaderType::Single, false);
            a.0 = b[0];
            let fh = FrameHeader {
                channel_id: *channel_id,
                frame: a,
            };
            return Ok(Some(fh));
        }
        Ok(None)
    }
}

/// A frame of data for comunication in the android auto. When receiving frames, multi-frames are combined into a single frame.
#[derive(Debug)]
struct AndroidAutoFrame {
    /// The header of the frame
    header: FrameHeader,
    /// The data actually relayed in the frame
    data: Vec<u8>,
}

impl AndroidAutoFrame {
    /// The largest payload for a single frame
    const MAX_FRAME_DATA_SIZE: usize = 0x4000;
    #[allow(dead_code)]
    /// Currently unused function for building a set of frames for a large packet
    fn build_multi_frame(f: FrameHeader, d: Vec<u8>) -> Vec<Self> {
        let mut m = Vec::new();
        if d.len() < Self::MAX_FRAME_DATA_SIZE {
            let fr = AndroidAutoFrame { header: f, data: d };
            m.push(fr);
        } else {
            let packets = d.chunks(Self::MAX_FRAME_DATA_SIZE);
            let max = packets.len();
            for (i, p) in packets.enumerate() {
                let first = i == 0;
                let last = i == (max - 1);
                let mut h = f;
                if first {
                    h.frame.set_frame_type(FrameHeaderType::First);
                } else if last {
                    h.frame.set_frame_type(FrameHeaderType::Last);
                } else {
                    h.frame.set_frame_type(FrameHeaderType::Middle);
                }
                let fr = AndroidAutoFrame {
                    header: h,
                    data: p.to_vec(),
                };
                m.push(fr);
            }
        }
        m
    }

    async fn decrypt(
        &mut self,
        ssl_stream: &mut rustls::client::ClientConnection,
    ) -> Result<(), FrameReceiptError> {
        if self.header.frame.get_encryption() {
            let mut plain_data = vec![0u8; self.data.len()];
            let mut cursor = Cursor::new(&self.data);
            let mut index = 0;
            loop {
                let n = ssl_stream
                    .read_tls(&mut cursor)
                    .map_err(FrameReceiptError::TlsReadError)?;
                if n == 0 {
                    break;
                }
                let pnp = ssl_stream
                    .process_new_packets()
                    .map_err(FrameReceiptError::TlsProcessingError)?;

                loop {
                    let amount = pnp.plaintext_bytes_to_read();
                    if amount > 0 {
                        match ssl_stream.reader().read(&mut plain_data[index..]) {
                            Ok(0) => break, // EOF for now
                            Ok(n) => index += n,
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                            Err(e) => return Err(FrameReceiptError::TlsReadError(e)),
                        }
                    } else {
                        break;
                    }
                }
            }
            self.header.frame.set_encryption(false);
            self.data = plain_data[0..index].to_vec();
        }
        Ok(())
    }

    /// Build a vec with the frame that is ready to send out over the connection to the compatible android auto device.
    /// If necessary, the data will be encrypted.
    async fn build_vec(
        &self,
        stream: Option<&mut rustls::client::ClientConnection>,
    ) -> Result<Vec<u8>, SslError> {
        let mut buf = Vec::new();
        self.header.add_to(&mut buf);
        if self.header.frame.get_encryption() {
            if let Some(stream) = stream {
                let mut data = Vec::new();
                stream
                    .writer()
                    .write_all(&self.data)
                    .map_err(SslError::Write)?;
                stream.write_tls(&mut data).map_err(SslError::Tls)?;
                if data.is_empty() {
                    return Err(SslError::NoOutput);
                }
                let mut p = (data.len() as u16).to_be_bytes().to_vec();
                buf.append(&mut p);
                buf.append(&mut data);
            } else {
                return Err(SslError::MissingStream);
            }
        } else {
            let mut data = self.data.clone();
            let mut p = (data.len() as u16).to_be_bytes().to_vec();
            buf.append(&mut p);
            buf.append(&mut data);
        }
        Ok(buf)
    }
}

/// The errors that can occur in ssl communication
#[derive(Debug)]
pub enum SslError {
    /// An error writing ssl data
    Write(std::io::Error),
    /// A write tls error
    Tls(std::io::Error),
    /// An empty packet was received
    NoOutput,
    /// The ssl stream is missing
    MissingStream,
}

/// Responsible for receiving a full frame from the compatible android auto device
struct AndroidAutoFrameReceiver {
    /// Length received so far
    chunk_length: Vec<u8>,
    /// The length of the frame to receive, if it is known yet
    len: Option<u16>,
    /// The data for the current frame
    current_frame: Vec<u8>,
}

impl AndroidAutoFrameReceiver {
    /// Construct a new frame receiver
    fn new() -> Self {
        Self {
            chunk_length: Vec::new(),
            len: None,
            current_frame: Vec::new(),
        }
    }

    /// Read one frame off the wire. Fragments of a multi-frame message are
    /// returned individually: each fragment carries its own TLS record, so they
    /// must reach the decryptor in wire order. Reassembly happens on the
    /// plaintext side, in [`FrameAssembler`].
    async fn read<T: tokio::io::AsyncRead + Unpin>(
        &mut self,
        header: &FrameHeader,
        stream: &mut T,
    ) -> Result<Option<AndroidAutoFrame>, FrameReceiptError> {
        if self.len.is_none() {
            if header.frame.get_frame_type() == FrameHeaderType::First {
                let mut p = [0u8; 6];
                stream
                    .read_exact(&mut p)
                    .await
                    .map_err(|e| match e.kind() {
                        std::io::ErrorKind::TimedOut => FrameReceiptError::TimeoutHeader,
                        std::io::ErrorKind::UnexpectedEof => FrameReceiptError::Disconnected,
                        _ => FrameReceiptError::UnexpectedDuringFrameLength(e),
                    })?;
                let len = u16::from_be_bytes([p[0], p[1]]);
                self.len.replace(len);
            } else {
                let mut p = [0u8; 2];
                stream
                    .read_exact(&mut p)
                    .await
                    .map_err(|e| match e.kind() {
                        std::io::ErrorKind::TimedOut => FrameReceiptError::TimeoutHeader,
                        std::io::ErrorKind::UnexpectedEof => FrameReceiptError::Disconnected,
                        _ => FrameReceiptError::UnexpectedDuringFrameLength(e),
                    })?;
                let len = u16::from_be_bytes(p);
                self.len.replace(len);
            }
        }

        if let Some(len) = &self.len {
            let mut data_frame = vec![0u8; *len as usize];
            stream
                .read_exact(&mut data_frame)
                .await
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::TimedOut => FrameReceiptError::TimeoutHeader,
                    std::io::ErrorKind::UnexpectedEof => FrameReceiptError::Disconnected,
                    _ => FrameReceiptError::UnexpectedDuringFrameContents(e),
                })?;
            self.len.take();
            return Ok(Some(AndroidAutoFrame {
                header: *header,
                data: data_frame,
            }));
        }
        Ok(None)
    }
}

/// Reassembles multi-frame messages from their fragments, per channel.
///
/// Fragments are tracked per channel because the peer interleaves frames from
/// different channels between the `First` and `Last` of a fragmented message.
#[derive(Default)]
struct FrameAssembler {
    /// Payload accumulated so far for each channel with a message in progress.
    partial: std::collections::HashMap<ChannelId, Vec<u8>>,
}

impl FrameAssembler {
    /// Feed a frame in. Returns the complete message once its final fragment
    /// has arrived, or `None` while a multi-frame message is still incomplete.
    fn push(&mut self, mut frame: AndroidAutoFrame) -> Option<AndroidAutoFrame> {
        let channel = frame.header.channel_id;
        match frame.header.frame.get_frame_type() {
            FrameHeaderType::Single => Some(frame),
            FrameHeaderType::First => {
                self.partial.insert(channel, std::mem::take(&mut frame.data));
                None
            }
            FrameHeaderType::Middle => {
                match self.partial.get_mut(&channel) {
                    Some(buf) => buf.append(&mut frame.data),
                    None => tracing::warn!(
                        "Dropping middle fragment on channel {channel} with no preceding first"
                    ),
                }
                None
            }
            FrameHeaderType::Last => {
                let Some(mut data) = self.partial.remove(&channel) else {
                    tracing::warn!(
                        "Dropping last fragment on channel {channel} with no preceding first"
                    );
                    return None;
                };
                data.append(&mut frame.data);
                frame.data = data;
                frame.header.frame.set_frame_type(FrameHeaderType::Single);
                Some(frame)
            }
        }
    }
}

#[cfg(feature = "wireless")]
/// A message sent or received over the android auto bluetooth connection. Used for setting up wireless android auto.
enum AndroidAutoBluetoothMessage {
    /// A request for socket information
    SocketInfoRequest(Bluetooth::SocketInfoRequest),
    /// A message relaying network information to the other party
    NetworkInfoMessage(Bluetooth::NetworkInfo),
}

#[cfg(feature = "wireless")]
impl AndroidAutoBluetoothMessage {
    /// Build an `AndroidAutoMessage` from self
    fn as_message(&self) -> AndroidAutoRawBluetoothMessage {
        use protobuf::Message;
        match self {
            AndroidAutoBluetoothMessage::SocketInfoRequest(m) => AndroidAutoRawBluetoothMessage {
                t: Bluetooth::MessageId::BLUETOOTH_SOCKET_INFO_REQUEST as u16,
                message: m.write_to_bytes().unwrap(),
            },
            AndroidAutoBluetoothMessage::NetworkInfoMessage(m) => AndroidAutoRawBluetoothMessage {
                t: Bluetooth::MessageId::BLUETOOTH_NETWORK_INFO_MESSAGE as u16,
                message: m.write_to_bytes().unwrap(),
            },
        }
    }
}

#[cfg(feature = "wireless")]
impl From<AndroidAutoRawBluetoothMessage> for Vec<u8> {
    fn from(value: AndroidAutoRawBluetoothMessage) -> Self {
        let mut buf = Vec::new();
        let b = value.message.len() as u16;
        let a = b.to_be_bytes();
        buf.push(a[0]);
        buf.push(a[1]);
        let a = value.t.to_be_bytes();
        buf.push(a[0]);
        buf.push(a[1]);
        for b in value.message {
            buf.push(b);
        }
        buf
    }
}

/// The trait that all channel handlers must implement for android auto channels.
#[enum_dispatch::enum_dispatch]
trait ChannelHandlerTrait {
    /// Process data received that is specific to this channel. Return an error for any packets that were not handled that should cause communication to stop.
    async fn receive_data<T: AndroidAutoMainTrait + ?Sized>(
        &self,
        msg: AndroidAutoFrame,
        stream: &WriteHalf,
        _config: &AndroidAutoConfiguration,
        _main: &T,
    ) -> Result<(), FrameIoError>;

    /// Construct the channeldescriptor with the channel handler so it can be conveyed to the compatible android auto device
    fn build_channel<T: AndroidAutoMainTrait + ?Sized>(
        &self,
        config: &AndroidAutoConfiguration,
        chanid: ChannelId,
        main: &T,
    ) -> Option<ChannelDescriptor>;

    /// Set the list of all channels for the current channel. Only used for the control channel. This is because the control channel must be created first.
    fn set_channels(&self, _chans: Vec<ChannelDescriptor>) {}
}

/// A message sent for an av channel
#[derive(Debug)]
enum AvChannelMessage {
    /// A message to start setup of the av channel
    SetupRequest(ChannelId, Wifi::AVChannelSetupRequest),
    /// A message that responds to a setup request
    SetupResponse(ChannelId, Wifi::AVChannelSetupResponse),
    /// Message requesting the focus of the video channel to be set
    VideoFocusRequest(ChannelId, Wifi::VideoFocusRequest),
    /// Message requesting to open the channel
    AvChannelOpen(ChannelId, Wifi::AVInputOpenRequest),
    /// Message indication the focus status of the video stream on the head unit
    VideoIndicationResponse(ChannelId, Wifi::VideoFocusIndication),
    /// The stream is about to start
    StartIndication(ChannelId, Wifi::AVChannelStartIndication),
    /// The stream is about to stop
    StopIndication(ChannelId, Wifi::AVChannelStopIndication),
    /// A media indication message, optionally containing a timestamp
    MediaIndication(ChannelId, Option<u64>, Vec<u8>),
    /// An acknowledgement of receiving a media indication message
    MediaIndicationAck(ChannelId, Wifi::AVMediaAckIndication),
}

impl From<AvChannelMessage> for AndroidAutoFrame {
    fn from(value: AvChannelMessage) -> Self {
        match value {
            AvChannelMessage::AvChannelOpen(_, _) => unimplemented!(),
            AvChannelMessage::MediaIndicationAck(chan, m) => {
                let mut data = m.write_to_bytes().unwrap();
                let t = Wifi::avchannel_message::Enum::AV_MEDIA_ACK_INDICATION as u16;
                let t = t.to_be_bytes();
                let mut m = Vec::new();
                m.push(t[0]);
                m.push(t[1]);
                m.append(&mut data);
                AndroidAutoFrame {
                    header: FrameHeader {
                        channel_id: chan,
                        frame: FrameHeaderContents::new(true, FrameHeaderType::Single, false),
                    },
                    data: m,
                }
            }
            AvChannelMessage::SetupRequest(_, _) => unimplemented!(),
            AvChannelMessage::SetupResponse(chan, m) => {
                let mut data = m.write_to_bytes().unwrap();
                let t = Wifi::avchannel_message::Enum::SETUP_RESPONSE as u16;
                let t = t.to_be_bytes();
                let mut m = Vec::new();
                m.push(t[0]);
                m.push(t[1]);
                m.append(&mut data);
                AndroidAutoFrame {
                    header: FrameHeader {
                        channel_id: chan,
                        frame: FrameHeaderContents::new(true, FrameHeaderType::Single, false),
                    },
                    data: m,
                }
            }
            AvChannelMessage::MediaIndication(chan, timestamp, mut data) => {
                let (t, mut data) = if let Some(ts) = timestamp {
                    let mut m = Vec::new();
                    let mut tsb = ts.to_be_bytes().to_vec();
                    m.append(&mut tsb);
                    m.append(&mut data);
                    (
                        Wifi::avchannel_message::Enum::AV_MEDIA_WITH_TIMESTAMP_INDICATION as u16,
                        m,
                    )
                } else {
                    let mut m = Vec::new();
                    m.append(&mut data);
                    (Wifi::avchannel_message::Enum::AV_MEDIA_INDICATION as u16, m)
                };
                let t = t.to_be_bytes();
                let mut m = Vec::new();
                m.push(t[0]);
                m.push(t[1]);
                m.append(&mut data);
                AndroidAutoFrame {
                    header: FrameHeader {
                        channel_id: chan,
                        frame: FrameHeaderContents::new(true, FrameHeaderType::Single, false),
                    },
                    data: m,
                }
            }
            AvChannelMessage::VideoFocusRequest(_chan, _m) => unimplemented!(),
            AvChannelMessage::VideoIndicationResponse(chan, m) => {
                let mut data = m.write_to_bytes().unwrap();
                let t = Wifi::avchannel_message::Enum::VIDEO_FOCUS_INDICATION as u16;
                let t = t.to_be_bytes();
                let mut m = Vec::new();
                m.push(t[0]);
                m.push(t[1]);
                m.append(&mut data);
                AndroidAutoFrame {
                    header: FrameHeader {
                        channel_id: chan,
                        frame: FrameHeaderContents::new(true, FrameHeaderType::Single, false),
                    },
                    data: m,
                }
            }
            AvChannelMessage::StartIndication(_, _) => unimplemented!(),
            AvChannelMessage::StopIndication(_, _) => unimplemented!(),
        }
    }
}

impl TryFrom<&AndroidAutoFrame> for AvChannelMessage {
    type Error = String;
    fn try_from(value: &AndroidAutoFrame) -> Result<Self, Self::Error> {
        use protobuf::Enum;
        let mut ty = [0u8; 2];
        ty.copy_from_slice(&value.data[0..2]);
        let ty = u16::from_be_bytes(ty);
        if let Some(sys) = Wifi::avchannel_message::Enum::from_i32(ty as i32) {
            match sys {
                Wifi::avchannel_message::Enum::AV_MEDIA_WITH_TIMESTAMP_INDICATION => {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&value.data[2..10]);
                    let ts: u64 = u64::from_be_bytes(b);
                    Ok(Self::MediaIndication(
                        value.header.channel_id,
                        Some(ts),
                        value.data[10..].to_vec(),
                    ))
                }
                Wifi::avchannel_message::Enum::AV_MEDIA_INDICATION => Ok(Self::MediaIndication(
                    value.header.channel_id,
                    None,
                    value.data[2..].to_vec(),
                )),
                Wifi::avchannel_message::Enum::SETUP_REQUEST => {
                    let m = Wifi::AVChannelSetupRequest::parse_from_bytes(&value.data[2..]);
                    match m {
                        Ok(m) => Ok(Self::SetupRequest(value.header.channel_id, m)),
                        Err(e) => Err(format!("Invalid channel setup request: {}", e)),
                    }
                }
                Wifi::avchannel_message::Enum::START_INDICATION => {
                    let m = Wifi::AVChannelStartIndication::parse_from_bytes(&value.data[2..]);
                    match m {
                        Ok(m) => Ok(Self::StartIndication(value.header.channel_id, m)),
                        Err(e) => Err(format!("Invalid channel start request: {}", e)),
                    }
                }
                Wifi::avchannel_message::Enum::STOP_INDICATION => {
                    let m = Wifi::AVChannelStopIndication::parse_from_bytes(&value.data[2..]);
                    match m {
                        Ok(m) => Ok(Self::StopIndication(value.header.channel_id, m)),
                        Err(e) => Err(format!("Invalid channel stop request: {}", e)),
                    }
                }
                Wifi::avchannel_message::Enum::SETUP_RESPONSE => unimplemented!(),
                Wifi::avchannel_message::Enum::AV_MEDIA_ACK_INDICATION => {
                    let m = Wifi::AVMediaAckIndication::parse_from_bytes(&value.data[2..]);
                    match m {
                        Ok(m) => Ok(Self::MediaIndicationAck(value.header.channel_id, m)),
                        Err(e) => Err(format!("Invalid channel stop request: {}", e)),
                    }
                }
                Wifi::avchannel_message::Enum::AV_INPUT_OPEN_REQUEST => {
                    let m = Wifi::AVInputOpenRequest::parse_from_bytes(&value.data[2..]);
                    match m {
                        Ok(m) => Ok(Self::AvChannelOpen(value.header.channel_id, m)),
                        Err(e) => Err(format!("Invalid request: {}", e)),
                    }
                }
                Wifi::avchannel_message::Enum::AV_INPUT_OPEN_RESPONSE => todo!(),
                Wifi::avchannel_message::Enum::VIDEO_FOCUS_REQUEST => {
                    let m = Wifi::VideoFocusRequest::parse_from_bytes(&value.data[2..]);
                    match m {
                        Ok(m) => Ok(Self::VideoFocusRequest(value.header.channel_id, m)),
                        Err(e) => Err(format!("Invalid request: {}", e)),
                    }
                }
                Wifi::avchannel_message::Enum::VIDEO_FOCUS_INDICATION => unimplemented!(),
            }
        } else {
            Err(format!("Not converted message: {:x?}", value.data))
        }
    }
}

/// The server verifier for android auto head units. This verifies the certificate in the android auto compatible device (probably a phone)
#[derive(Debug)]
struct AndroidAutoServerVerifier {
    /// The object providing most of the functionality for server verification
    base: Arc<rustls::client::WebPkiServerVerifier>,
}

impl AndroidAutoServerVerifier {
    /// Build a new server verifier using the given root certificate store
    fn new(roots: Arc<rustls::RootCertStore>) -> Self {
        Self {
            base: rustls::client::WebPkiServerVerifier::builder(roots)
                .build()
                .unwrap(),
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for AndroidAutoServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.base.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.base.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.base.supported_verify_schemes()
    }
}

/// The channel handler type that covers all possible channel handlers
#[enum_dispatch::enum_dispatch(ChannelHandlerTrait)]
enum ChannelHandler {
    Control(ControlChannelHandler),
    Bluetooth(BluetoothChannelHandler),
    AvInput(AvInputChannelHandler),
    SystemAudio(SystemAudioChannelHandler),
    SpeechAudio(SpeechAudioChannelHandler),
    Sensor(SensorChannelHandler),
    Video(VideoChannelHandler),
    Navigation(NavigationChannelHandler),
    MediaStatus(MediaStatusChannelHandler),
    Input(InputChannelHandler),
    MediaAudio(MediaAudioChannelHandler),
}

/// This is a wrapper around a join handle, it aborts the handle when it is dropped.
struct DroppingJoinHandle<T> {
    /// The handle for the struct
    handle: tokio::task::JoinHandle<T>,
}

impl<T> Drop for DroppingJoinHandle<T> {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[cfg(feature = "wireless")]
/// The handler function for a single bluetooth connection
async fn handle_bluetooth_client(
    stream: &mut BluetoothStream,
    network2: &NetworkInformation,
) -> Result<(), String> {
    tracing::info!("Got a bluetooth client");
    tracing::info!(
        "Advertising wireless Android Auto: ssid={:?} bssid={:?} security={:?} ap_type={:?} \
         projection endpoint={}:{}",
        network2.ssid,
        network2.mac_addr,
        network2.security_mode,
        network2.ap_type,
        network2.ip,
        network2.port
    );

    /// Serialise the Wi-Fi credentials (SSID/PSK/BSSID/security) for the phone.
    fn network_info_frame(network: &NetworkInformation) -> Vec<u8> {
        let mut net = Bluetooth::NetworkInfo::new();
        net.set_ssid(network.ssid.clone());
        net.set_psk(network.psk.clone());
        net.set_mac_addr(network.mac_addr.clone());
        net.set_security_mode(network.security_mode);
        net.set_ap_type(network.ap_type);
        AndroidAutoBluetoothMessage::NetworkInfoMessage(net)
            .as_message()
            .into()
    }

    /// Serialise the address the phone should open the projection socket to.
    fn socket_info_frame(network: &NetworkInformation) -> Vec<u8> {
        let mut s = Bluetooth::SocketInfoRequest::new();
        s.set_ip_address(network.ip.clone());
        s.set_port(network.port as u32);
        AndroidAutoBluetoothMessage::SocketInfoRequest(s)
            .as_message()
            .into()
    }

    // Order matters. The head unit opens with WIFI_START_REQUEST (the socket
    // info); the phone then asks for credentials with
    // BLUETOOTH_NETWORK_INFO_REQUEST and only afterwards joins the AP. Sending
    // the credentials first makes the phone reject the start request outright
    // with STATUS_INVALID_HOST (within milliseconds, before it ever touches the
    // radio).
    stream
        .write_all(&socket_info_frame(network2))
        .await
        .map_err(|e| e.to_string())?;

    // Some clients (e.g. recent Pixels) never send the credentials request and
    // expect the network to be advertised proactively, so push it right after
    // the start request as well. The request branch below resends it for the
    // clients that do ask.
    stream
        .write_all(&network_info_frame(network2))
        .await
        .map_err(|e| e.to_string())?;

    // The phone reports progress asynchronously via BLUETOOTH_WIFI_CONNECT_STATUS
    // while it joins the AP. A failure there usually just means it had not
    // associated yet when it tried the projection socket, so re-advertise the
    // endpoint a few times before giving up.
    let mut connect_retries = 0u32;
    loop {
        let mut ty = [0u8; 2];
        let mut len = [0u8; 2];
        stream
            .read_exact(&mut len)
            .await
            .map_err(|e| e.to_string())?;
        stream
            .read_exact(&mut ty)
            .await
            .map_err(|e| e.to_string())?;
        let len = u16::from_be_bytes(len);
        let ty = u16::from_be_bytes(ty);
        let mut message = vec![0; len as usize];
        stream
            .read_exact(&mut message)
            .await
            .map_err(|e| e.to_string())?;
        use protobuf::Enum;
        tracing::debug!(
            "Bluetooth frame in: id={} ({:?}) len={} {:02x?}",
            ty,
            Bluetooth::MessageId::from_i32(ty as i32),
            len,
            message
        );
        match Bluetooth::MessageId::from_i32(ty as i32) {
            Some(m) => match m {
                Bluetooth::MessageId::BLUETOOTH_SOCKET_INFO_REQUEST => {
                    tracing::debug!("Bluetooth socket info request; ending negotiation");
                    break;
                }
                Bluetooth::MessageId::BLUETOOTH_NETWORK_INFO_REQUEST => {
                    tracing::debug!("Network info for bluetooth response: {:?}", network2);
                    let _ = stream.write_all(&network_info_frame(network2)).await;
                }
                Bluetooth::MessageId::BLUETOOTH_WIFI_CONNECT_STATUS => {
                    let status = Bluetooth::ConnectStatus::parse_from_bytes(&message)
                        .map(|m| m.status())
                        .unwrap_or_default();
                    let named = Status::from_i32(status);
                    if status == Status::STATUS_SUCCESS as i32 {
                        tracing::info!("Phone joined the Android Auto access point");
                    } else if connect_retries < BT_CONNECT_STATUS_RETRIES {
                        connect_retries += 1;
                        tracing::warn!(
                            "Phone reported wifi connect status {} ({:?}); re-advertising \
                             {}:{} (attempt {}/{})",
                            status,
                            named,
                            network2.ip,
                            network2.port,
                            connect_retries,
                            BT_CONNECT_STATUS_RETRIES
                        );
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        let _ = stream.write_all(&socket_info_frame(network2)).await;
                    } else {
                        return Err(format!(
                            "Phone could not reach the head unit at {}:{} (wifi connect \
                             status {} {:?}); check that the AP is up on 5 GHz, that the \
                             phone associated, and that the projection port is listening",
                            network2.ip, network2.port, status, named
                        ));
                    }
                }
                Bluetooth::MessageId::BLUETOOTH_SOCKET_INFO_RESPONSE => {
                    let message = Bluetooth::SocketInfoResponse::parse_from_bytes(&message);
                    tracing::debug!("Bluetooth socket info response: {:?}", message);
                    if let Ok(m) = message {
                        if m.status() == Status::STATUS_SUCCESS {
                            break;
                        }
                    }
                }
                other => {
                    tracing::warn!("Unhandled bluetooth message {:?}: {:x?}", other, message);
                }
            },
            _ => {
                tracing::warn!("Unknown bluetooth packet {} {:x?}", ty, message);
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tracing::debug!("Ending bluetooth comms");
    Ok(())
}

#[cfg(feature = "wireless")]
/// Maximum time allowed for the Bluetooth socket/network negotiation with a
/// phone before the client is dropped.
const BT_NEGOTIATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[cfg(feature = "wireless")]
/// How many times a failing `BLUETOOTH_WIFI_CONNECT_STATUS` is answered by
/// re-advertising the network and projection endpoint before giving up.
const BT_CONNECT_STATUS_RETRIES: u32 = 4;

#[cfg(feature = "wireless")]
/// Runs the bluetooth service that allows wireless android auto connections to start up
async fn bluetooth_service(
    mut profile: bluetooth_rust::BluetoothRfcommProfileAsync,
    wireless: Arc<dyn AndroidAutoWirelessTrait>,
) -> Result<(), String> {
    tracing::debug!("Starting bluetooth service");
    loop {
        if let Ok(c) = profile.connectable().await {
            let network2 = wireless.get_wifi_details();
            use bluetooth_rust::BluetoothRfcommConnectableAsyncTrait;
            let mut stream =
                bluetooth_rust::BluetoothRfcommConnectableAsyncTrait::accept(c).await?;
            // Bound the negotiation: a phone that connects over RFCOMM but never
            // finishes the socket/network exchange must not hang this task
            // forever.
            match tokio::time::timeout(
                BT_NEGOTIATION_TIMEOUT,
                handle_bluetooth_client(&mut stream.0, &network2),
            )
            .await
            {
                Ok(e) => tracing::debug!("Bluetooth client disconnected: {:?}", e),
                Err(_) => tracing::warn!(
                    "Bluetooth negotiation timed out after {:?}; dropping client",
                    BT_NEGOTIATION_TIMEOUT
                ),
            }
        }
    }
}

#[cfg(feature = "wireless")]
/// Runs the wifi service for android auto
async fn wifi_service<T: AndroidAutoWirelessTrait + Send + ?Sized>(
    wireless: Arc<T>,
) -> Result<ConnectionType, String> {
    let network = wireless.get_wifi_details();

    tracing::info!(
        "Starting android auto wireless service on port {}",
        network.port
    );
    if let Ok(a) = tokio::net::TcpListener::bind(format!("0.0.0.0:{}", network.port)).await {
        tracing::debug!("Starting wifi listener");
        loop {
            if let Ok((stream, _addr)) = a.accept().await {
                let _ = stream.set_nodelay(true);
                return Ok(ConnectionType::Wireless(stream));
            }
        }
    } else {
        Err(format!("Failed to listen on port {} tcp", network.port))
    }
}

/// Interval between keep-alive pings sent to the connected phone.
const PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// Maximum time without a ping response before the connection is considered
/// dead. Generous enough (several missed pings) to avoid false positives on a
/// briefly busy link, but short enough to recover from a frozen phone quickly.
const PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Maximum time allowed for the SSL/version handshake to complete before the
/// connection is abandoned.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Current time as microseconds since the Unix epoch, saturating to 0 if the
/// system clock is set before the epoch.
fn now_epoch_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// Handle a single android auto device for a head unit
async fn handle_client_generic<
    T: AndroidAutoMainTrait + ?Sized,
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
>(
    reader: R,
    writer: W,
    config: AndroidAutoConfiguration,
    main: &Box<T>,
) -> Result<(), ClientError> {
    tracing::info!("Got android auto client");
    let mut root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let aautocertder = {
        let mut br = std::io::Cursor::new(cert::AAUTO_CERT.to_string().as_bytes().to_vec());
        let aautocertpem = rustls::pki_types::pem::from_buf(&mut br)
            .map_err(|_| ClientError::InvalidRootCert)?
            .ok_or(ClientError::InvalidRootCert)?;
        CertificateDer::from_pem(aautocertpem.0, aautocertpem.1)
            .ok_or(ClientError::InvalidRootCert)?
    };

    let client_cert_data_pem = if let Some(custom) = &config.custom_certificate {
        custom
    } else {
        &(
            cert::CERTIFICATE.to_string().as_bytes().to_vec(),
            cert::PRIVATE_KEY.to_string().as_bytes().to_vec(),
        )
    };

    let cert = {
        let mut br = std::io::Cursor::new(&client_cert_data_pem.0);
        let aautocertpem = rustls::pki_types::pem::from_buf(&mut br)
            .map_err(|_| ClientError::InvalidClientCertificate)?
            .ok_or(ClientError::InvalidClientCertificate)?;
        CertificateDer::from_pem(aautocertpem.0, aautocertpem.1)
            .ok_or(ClientError::InvalidClientCertificate)?
    };
    let key = {
        let mut br = std::io::Cursor::new(&client_cert_data_pem.1);
        let aautocertpem = rustls::pki_types::pem::from_buf(&mut br)
            .map_err(|_| ClientError::InvalidClientPrivateKey)?
            .ok_or(ClientError::InvalidClientPrivateKey)?;
        rustls::pki_types::PrivateKeyDer::from_pem(aautocertpem.0, aautocertpem.1)
            .ok_or(ClientError::InvalidClientPrivateKey)?
    };
    let cert = vec![cert];
    root_store
        .add(aautocertder)
        .map_err(|_| ClientError::InvalidRootCert)?;
    let root_store = Arc::new(root_store);
    let mut ssl_client_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store.clone())
        .with_client_auth_cert(cert, key)
        .unwrap();
    let sver = Arc::new(AndroidAutoServerVerifier::new(root_store));
    ssl_client_config.dangerous().set_certificate_verifier(sver);
    let sslconfig = Arc::new(ssl_client_config);
    let server = "idontknow.com".try_into().unwrap();
    let ssl_client =
        rustls::ClientConnection::new(sslconfig, server).expect("Failed to build ssl client");
    let sm = StreamMux::new(ssl_client, writer, reader);
    let message_recv = main.get_receiver().await;
    let sm = sm.split();
    let sm2 = sm.1.clone();
    let kill = tokio::sync::oneshot::channel::<()>();
    let kill2 = tokio::sync::oneshot::channel::<()>();

    // ── Connection watchdogs ──────────────────────────────────────────────
    // `last_pong` is updated by the control channel whenever a ping response
    // arrives; the keep-alive task uses it to detect an unresponsive phone.
    // It is seeded with the current time so the timeout is measured from the
    // start of the connection rather than firing immediately.
    let last_pong = Arc::new(std::sync::atomic::AtomicU64::new(now_epoch_micros()));
    // Set once the SSL handshake completes; the handshake watchdog tears the
    // connection down if this never happens within HANDSHAKE_TIMEOUT.
    let handshake_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Each watchdog signals on its own oneshot when it decides the connection
    // is dead (oneshot senders cannot be shared between the two tasks).
    let ping_watchdog = tokio::sync::oneshot::channel::<()>();
    let handshake_watchdog = tokio::sync::oneshot::channel::<()>();

    let _task2 = if let Some(mut msgr) = message_recv {
        let jh: tokio::task::JoinHandle<
            Result<(), tokio::sync::mpsc::error::SendError<SslThreadData>>,
        > = tokio::task::spawn(async move {
            while let Some(m) = msgr.recv().await {
                if let Err(e) = sm2.write_message(m).await {
                    tracing::error!("Error passing message: {:?}", e);
                    let _ = kill.0.send(());
                    return Err(e);
                }
            }
            Ok(())
        });
        Some(DroppingJoinHandle { handle: jh })
    } else {
        None
    };

    let sm3 = sm.1.clone();
    let ping_last_pong = last_pong.clone();
    let ping_watchdog_tx = ping_watchdog.0;
    tokio::spawn(async move {
        tokio::select! {
            _ = async move {
                loop {
                    tokio::time::sleep(PING_INTERVAL).await;
                    // If the phone has not answered a ping within the timeout
                    // window the link is dead (frozen app, dropped wifi, …).
                    // Signal the main loop to tear the connection down instead
                    // of waiting for a TCP error that may never come.
                    let now = now_epoch_micros();
                    let last = ping_last_pong.load(std::sync::atomic::Ordering::Relaxed);
                    if now.saturating_sub(last) > PING_TIMEOUT.as_micros() as u64 {
                        tracing::error!(
                            "Ping watchdog: no ping response in {:?}; \
                             declaring the connection dead",
                            PING_TIMEOUT
                        );
                        let _ = ping_watchdog_tx.send(());
                        break;
                    }
                    let mut m = Wifi::PingRequest::new();
                    m.set_timestamp(now as i64);
                    if let Err(e) = sm3
                        .write_frame(AndroidAutoControlMessage::PingRequest(m).into())
                        .await
                    {
                        tracing::warn!("Error sending ping request {:?}", e);
                    }
                }
            } => {}
            _ = kill2.1 => {
            }
        }
        tracing::debug!("Exiting pinger");
    });

    // Handshake watchdog: if the SSL/version handshake does not complete in
    // time, signal the main loop to abandon the connection so a stalled phone
    // cannot hang the worker indefinitely.
    let handshake_done_wd = handshake_done.clone();
    let handshake_watchdog_tx = handshake_watchdog.0;
    let _handshake_watchdog_task = DroppingJoinHandle {
        handle: tokio::spawn(async move {
            tokio::time::sleep(HANDSHAKE_TIMEOUT).await;
            if !handshake_done_wd.load(std::sync::atomic::Ordering::Relaxed) {
                tracing::error!(
                    "Handshake watchdog: SSL/version handshake did not complete \
                     within {:?}; closing the connection",
                    HANDSHAKE_TIMEOUT
                );
                let _ = handshake_watchdog_tx.send(());
            } else {
                // Handshake completed in time. Keep the sender alive forever so
                // that dropping it does not wake the main `select!` below and
                // tear down a perfectly healthy connection. The task is aborted
                // via its DroppingJoinHandle when the connection ends.
                std::future::pending::<()>().await;
            }
        }),
    };

    tracing::debug!("Sending channel handlers");
    {
        let mut channel_handlers: Vec<ChannelHandler> = Vec::new();
        channel_handlers.push(ControlChannelHandler::new(last_pong.clone()).into());
        channel_handlers.push(InputChannelHandler {}.into());
        channel_handlers.push(SensorChannelHandler {}.into());
        channel_handlers.push(VideoChannelHandler::new().into());
        channel_handlers.push(MediaAudioChannelHandler {}.into());
        channel_handlers.push(SpeechAudioChannelHandler {}.into());
        channel_handlers.push(SystemAudioChannelHandler {}.into());
        channel_handlers.push(AvInputChannelHandler {}.into());
        if main.supports_bluetooth().is_some() {
            channel_handlers.push(BluetoothChannelHandler {}.into());
        }
        if main.supports_navigation().is_some() {
            channel_handlers.push(NavigationChannelHandler {}.into());
        }
        channel_handlers.push(MediaStatusChannelHandler {}.into());

        let mut chans = Vec::new();
        for (index, handler) in channel_handlers.iter().enumerate() {
            let chan: ChannelId = index as u8;
            if let Some(chan) = handler.build_channel(&config, chan, main.as_ref()) {
                chans.push(chan);
            }
        }
        channel_handlers.get_mut(0).unwrap().set_channels(chans);
        {
            let mut ch = CHANNEL_HANDLERS.write().await;
            ch.clear();
            tracing::debug!(
                "Adding {} channels to CHANNEL_HANDLERS",
                channel_handlers.len()
            );
            ch.append(&mut channel_handlers);
        }
    }
    tracing::debug!("Sending version request");
    sm.1.write_frame(AndroidAutoControlMessage::VersionRequest.into())
        .await
        .map_err(|e| {
            let e2: FrameIoError = e.into();
            e2
        })?;
    let channel_handlers = CHANNEL_HANDLERS.read().await;
    tracing::debug!("Waiting on first packet from android auto client");

    tokio::select! {
        a = do_android_auto_loop(channel_handlers, sm.0, &sm.1, config, main, handshake_done) => {
            // Surface why the receive loop ended. An `Err` here is the most
            // common silent teardown cause (a channel handler failed, or the
            // SSL reader/decrypt thread went away); logging it at warn/error
            // makes the reason visible even when info-level lifecycle messages
            // are filtered out.
            match a {
                Ok(()) => tracing::warn!("Android Auto receive loop ended cleanly"),
                Err(e) => tracing::error!("Android Auto receive loop ended with error: {:?}", e),
            }
        }
        _ = kill.1 => {
            tracing::warn!("Android Auto connection killed by message-sender task");
        }
        _ = ping_watchdog.1 => {
            tracing::error!("Ping watchdog fired; closing android auto connection");
        }
        _ = handshake_watchdog.1 => {
            tracing::error!("Handshake watchdog fired; closing android auto connection");
        }
    }
    kill2.0.send(());
    Ok(())
}

async fn do_android_auto_loop<T: AndroidAutoMainTrait + ?Sized>(
    channel_handlers: RwLockReadGuard<'_, Vec<ChannelHandler>>,
    mut sm: ReadHalf,
    sr: &WriteHalf,
    config: AndroidAutoConfiguration,
    main: &Box<T>,
    handshake_done: Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), ClientError> {
    loop {
        if let Some(f) = sm.recv().await {
            match f {
                SslThreadResponse::Data(f) => {
                    if let Some(handler) = channel_handlers.get(f.header.channel_id as usize) {
                        let chan = f.header.channel_id;
                        if let Err(e) = handler.receive_data(f, sr, &config, main.as_ref()).await {
                            tracing::error!(
                                "Channel {} handler failed; tearing down session: {:?}",
                                chan,
                                e
                            );
                            return Err(e.into());
                        }
                    } else {
                        panic!("Unknown channel id: {:?}", f.header.channel_id);
                    }
                }
                SslThreadResponse::HandshakeComplete => {
                    sr.write_frame(AndroidAutoControlMessage::SslAuthComplete(true).into())
                        .await?;
                    // Mark the handshake as done so its watchdog stands down.
                    handshake_done.store(true, std::sync::atomic::Ordering::Relaxed);
                    tracing::info!("SSL Handshake complete");
                }
                SslThreadResponse::ExitError(e) => {
                    tracing::error!("The ssl thread exited with an error: {}", e);
                    return Err(ClientError::SslThreadExit(e));
                }
            }
        } else {
            // The SSL response channel closed: the reader/SSL thread is gone,
            // so the connection is dead. Return instead of busy-looping.
            tracing::debug!("SSL response channel closed, ending android auto loop");
            return Err(ClientError::SslThreadExit(
                "ssl response channel closed".to_string(),
            ));
        }
    }
}

#[cfg(feature = "usb")]
/// Watch for a usb disconnect message from nusb
async fn watch_for_disconnect(device_address: Arc<nusb::DeviceInfo>) {
    let mut watcher = nusb::watch_devices().unwrap();
    while let Some(event) = watcher.next().await {
        match event {
            nusb::hotplug::HotplugEvent::Disconnected(_info) => {
                let devs = nusb::list_devices().await;
                if let Ok(mut devs) = devs {
                    if devs
                        .find(|a| {
                            a.busnum() == device_address.busnum()
                                && a.device_address() == device_address.device_address()
                        })
                        .is_none()
                    {
                        tracing::info!("Android Auto USB device disconnected");
                        break;
                    }
                } else {
                    break;
                }
            }
            _ => {}
        }
    }
}

/// A helper type for operating the android auto code
type AsyncFn =
    Box<dyn FnOnce() -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

#[cfg(feature = "usb")]
fn make_disconnect_watcher(device_address: nusb::DeviceInfo) -> AsyncFn {
    let device_address = std::sync::Arc::new(device_address);
    Box::new(move || {
        let device_address = device_address.clone();
        Box::pin(async move {
            watch_for_disconnect(device_address).await;
        })
    })
}

/// Token proving that [`setup`] has been called. Required to use the library's
/// main entry points so that initialisation cannot be forgotten.
///
/// Constructed exclusively by [`setup`]; users cannot build this type themselves.
/// The token is `Copy` so it can be stored and handed to multiple container
/// restarts without needing to call `setup` again.
#[derive(Clone, Copy)]
pub struct AndroidAutoSetup {
    _private: (),
}

/// Perform any setup required on startup of the library.
///
/// Returns an [`AndroidAutoSetup`] token that must be passed to [`AndroidAutoMainTrait::run`]
/// (and related methods). Requiring this token at the call site ensures that setup is
/// never accidentally skipped.
pub fn setup() -> AndroidAutoSetup {
    let cp = rustls::crypto::ring::default_provider();
    cp.install_default().expect("Failed to set ssl provider");
    AndroidAutoSetup { _private: () }
}
