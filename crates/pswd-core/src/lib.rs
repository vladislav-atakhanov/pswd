mod backend;
mod commit;
mod data;
mod header;
mod page;
mod pass_name;
mod storage;
mod tree;

use backend::StorageBackend;
pub(crate) use page::{DATA_START, MAX_PLAINTEXT, PAGE_SIZE, PageKind, PageStore};
pub use storage::{Storage, copy_all};

pub use data::DataReader;
pub use header::KdfParameters;
pub use pass_name::PassName;

use zeroize::Zeroizing;
pub type Password = Zeroizing<String>;
