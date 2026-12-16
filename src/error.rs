use std::fmt;
use std::io;

#[derive(Debug)]
pub enum AppError {
    Io { context: String, source: io::Error },
    Windows { api: &'static str, code: u32 },
    Message(String),
}

impl AppError {
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    pub fn windows(api: &'static str, code: u32) -> Self {
        Self::Windows { api, code }
    }

    pub fn message(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Windows { api, code } => {
                let os_error = io::Error::from_raw_os_error(*code as i32);
                write!(f, "{api} failed with Windows error {code}: {os_error}")
            }
            Self::Message(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Windows { .. } | Self::Message(_) => None,
        }
    }
}
