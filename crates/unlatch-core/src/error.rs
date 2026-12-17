use thiserror::Error;

pub type Result<T> = std::result::Result<T, UnlatchError>;

#[derive(Debug, Error)]
pub enum UnlatchError {
    #[error("invalid target path: {0}")]
    InvalidPath(String),

    #[error("target not found: {0}")]
    NotFound(String),

    #[error("permission denied: {0}")]
    AccessDenied(String),

    #[error("safety confirmation required: {0}")]
    ConfirmationRequired(String),

    #[error("operation blocked: {0}")]
    Blocked(String),

    #[error("Windows API {api} failed with code {code} (0x{code:08x}): {message}")]
    Win32 {
        api: &'static str,
        code: u32,
        message: String,
    },

    #[error("NT status error in {api}: 0x{status:08x}")]
    NtStatus { api: &'static str, status: u32 },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl UnlatchError {
    pub fn win32(api: &'static str, code: u32) -> Self {
        let message = std::io::Error::from_raw_os_error(code as i32).to_string();
        Self::Win32 { api, code, message }
    }
}
