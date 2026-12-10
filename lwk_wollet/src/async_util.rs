// based on https://users.rust-lang.org/t/rust-wasm-async-sleeping-for-100-milli-seconds-goes-up-to-1-minute/81177
use crate::Error;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
extern "C" {
    /// The JavaScript global scope's `setTimeout`: there in a page, a web worker, an
    /// extension's service worker and node alike (a page's `window` is not).
    #[wasm_bindgen(js_name = setTimeout, catch)]
    fn set_timeout(
        handler: &js_sys::Function,
        millis: i32,
    ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;
}

/// Sleep asynchronously for the given number of milliseconds on WASM targets, on the global
/// scope's timer.
#[cfg(target_arch = "wasm32")]
pub async fn async_sleep(millis: u64) -> Result<(), Error> {
    let millis = i32::try_from(millis).unwrap_or(i32::MAX);
    let mut cb = |resolve: js_sys::Function, reject: js_sys::Function| {
        if let Err(err) = set_timeout(&resolve, millis) {
            let message = Error::AsyncSleepFailed(format!("{err:?}")).to_string();
            let _ = reject.call1(&js_sys::Object::new().into(), &message.into());
        }
    };
    let p = js_sys::Promise::new(&mut cb);
    wasm_bindgen_futures::JsFuture::from(p)
        .await
        .map_err(|err| Error::AsyncSleepFailed(format!("{err:?}")))?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
/// Sleep asynchronously for the given number of milliseconds on non-WASM targets.
pub async fn async_sleep(millis: u64) -> Result<(), Error> {
    tokio::time::sleep(tokio::time::Duration::from_millis(millis)).await;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
/// Get the current time in milliseconds since the UNIX epoch
pub async fn async_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("Failed to get current time")
        .as_millis() as u64
}

#[cfg(target_arch = "wasm32")]
/// Get the current time in milliseconds since the UNIX epoch
pub async fn async_now() -> u64 {
    js_sys::Date::now() as u64
}
