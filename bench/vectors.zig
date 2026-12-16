//! Shared RFC 7677 section 3 vectors for the benchmark suite.

pub const username = "user";
pub const password = "pencil";
pub const client_nonce = "rOprNGfwEbeRWgbNEkqO";
pub const server_nonce = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
pub const rounds: u32 = 4096;

pub const salt = [_]u8{
    0x5b, 0x6d, 0x99, 0x68, 0x9d, 0x12, 0x35, 0x8e,
    0xec, 0xa0, 0x4b, 0x14, 0x12, 0x36, 0xfa, 0x81,
};

pub const client_first = "n,,n=user,r=" ++ client_nonce;
pub const server_first = "r=" ++ client_nonce ++ server_nonce ++
    ",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
pub const client_final = "c=biws,r=" ++ client_nonce ++ server_nonce ++
    ",p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
pub const server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
pub const stored_secret = "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$" ++
    "WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:" ++
    "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=";
