pub mod connection;
pub mod migrations;
pub mod repositories;
pub mod traits;

pub use connection::DbManager;
pub use repositories::{
    InMemoryProfileSessionStore, SqliteAccountRepository, SqliteAddonRepository,
    SqliteContinueWatchingRepository, SqliteFavoritesRepository, SqliteMetaRepository,
    SqliteProfileRepository, SqliteWatchedRepository, SqliteWatchlistRepository,
};
pub use traits::{
    Account, AccountRepository, AddFavoriteItemDto, AddWatchlistItemDto, AddonRepository,
    ContinueWatchingRecord, ContinueWatchingRepository, CreateAccountDto, CreateProfileDto,
    FavoriteItem, FavoritesRepository, InstalledAddonRecord, MarkWatchedDto, MetaRepository,
    Profile, ProfileRepository, ProfileResponse, ProfileSession, ProfileSessionStore,
    SelectProfileDto, SetPinDto, UpdateAccountDto, UpsertContinueWatchingDto, WatchedItem,
    WatchedRepository, WatchlistItem, WatchlistRepository,
};
