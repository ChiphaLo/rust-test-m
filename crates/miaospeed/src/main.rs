// musl's allocator serialises multi-threaded allocation and costs the
// h2/gRPC and AnyTLS paths over half their throughput in static builds.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    miaospeed::util::raise_nofile_limit();
    miaospeed::cli::run();
}
