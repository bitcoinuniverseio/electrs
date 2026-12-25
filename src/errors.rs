#![allow(unexpected_cfgs)]
error_chain! {
    types {
        Error, ErrorKind, ResultExt, Result;
    }

    errors {
        Connection(msg: String) {
            description("Connection error")
            display("Connection error: {}", msg)
        }

        Interrupt(sig: i32) {
            description("Interruption by external signal")
            display("Iterrupted by signal {}", sig)
        }

        TooManyUtxos(limit: usize) {
            description("Too many unspent transaction outputs. Contact support to raise limits.")
            display("Too many unspent transaction outputs (>{}). Contact support to raise limits.", limit)
        }

        TooManyTxs(limit: usize) {
            description("Too many history transactions. Contact support to raise limits.")
            display("Too many history transactions (>{}). Contact support to raise limits.", limit)
        }

        AddressReadUnfinished(height: usize) {
            description("The address history is still being read. Try again.")
            display("The address history is still being read (done up to block {}). Try again.", height)
        }

        NothingSent(msg: String) {
            description("The node did not take the request. Nothing was sent.")
            display("The node did not take the request. Nothing was sent. ({})", msg)
        }

        SendUnclear(msg: String) {
            description("The node did not confirm. The transaction may have been sent. Check it before sending again.")
            display("The node did not confirm. The transaction may have been sent. Check it before sending again. ({})", msg)
        }

        #[cfg(feature = "electrum-discovery")]
        ElectrumClient(e: electrum_client::Error) {
            description("Electrum client error")
            display("Electrum client error: {:?}", e)
        }

    }
}

#[cfg(feature = "electrum-discovery")]
impl From<electrum_client::Error> for Error {
    fn from(e: electrum_client::Error) -> Self {
        Error::from(ErrorKind::ElectrumClient(e))
    }
}
