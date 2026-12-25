// Scratch-disk result reader; the RustOS data volume is GPT entry 2 (512 B LBA).
use std::{
    env,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
};

struct Volume {
    f: File,
    base: u64,
    len: u64,
    pos: u64,
}
impl Read for Volume {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let k = (b.len() as u64).min(self.len - self.pos) as usize;
        self.f.seek(SeekFrom::Start(self.base + self.pos))?;
        let n = self.f.read(&mut b[..k])?;
        self.pos += n as u64;
        Ok(n)
    }
}
impl Write for Volume {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let k = (b.len() as u64).min(self.len - self.pos) as usize;
        self.f.seek(SeekFrom::Start(self.base + self.pos))?;
        let n = self.f.write(&b[..k])?;
        self.pos += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}
impl Seek for Volume {
    fn seek(&mut self, s: SeekFrom) -> io::Result<u64> {
        let p = match s {
            SeekFrom::Start(v) => v as i128,
            SeekFrom::End(v) => self.len as i128 + v as i128,
            SeekFrom::Current(v) => self.pos as i128 + v as i128,
        };
        if p < 0 || p > self.len as i128 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.pos = p as u64;
        Ok(self.pos)
    }
}
fn word(b: &[u8], at: usize) -> Result<u64, Box<dyn std::error::Error>> {
    let slice = b.get(at..at + 8).ok_or("truncated GPT field")?;
    let bytes: [u8; 8] = slice.try_into()?;
    Ok(u64::from_le_bytes(bytes))
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let disk = env::args_os().nth(1).ok_or("missing scratch disk argument")?;
    let mode = env::args().nth(2);
    let clear = mode.as_deref() == Some("clear");
    let member = match mode.as_deref() {
        None | Some("clear") => "apps/perfmore/result.txt",
        Some("trace") => "apps/winmsg-probe/winmsg.trace",
        Some("pe") => "apps/winmsg-probe/winmsg-probe.exe",
        Some("wayclick") => "apps/wayclick/wayclick.elf",
        Some("probe-elf") => "apps/perfmore/perfmore.elf",
        Some("phase") => "apps/winmsg-probe/winsrvd.phase",
        _ => return Err("unknown scratch data member".into()),
    };
    let mut f = OpenOptions::new().read(true).write(clear).open(disk)?;
    let filelen = f.metadata()?.len();
    let mut header = [0; 512];
    f.seek(SeekFrom::Start(512))?;
    f.read_exact(&mut header)?;
    let count = u32::from_le_bytes(header[80..84].try_into()?);
    let size = u32::from_le_bytes(header[84..88].try_into()?);
    if &header[0..8] != b"EFI PART" || count < 2 || size < 128 {
        return Err("invalid scratch GPT".into());
    }
    let entry = word(&header, 72)?
        .checked_mul(512)
        .and_then(|x| x.checked_add(u64::from(size)))
        .ok_or("bad GPT entry address")?;
    f.seek(SeekFrom::Start(entry))?;
    let mut part = [0; 128];
    f.read_exact(&mut part)?;
    let base = word(&part, 32)?.checked_mul(512).ok_or("bad data start")?;
    let end = word(&part, 40)?
        .checked_add(1)
        .and_then(|x| x.checked_mul(512))
        .ok_or("bad data end")?;
    if base < 1024 || end <= base || end > filelen || part[..16] == [0; 16] {
        return Err("invalid data volume extent".into());
    }
    let fs = fatfs::FileSystem::new(
        fatfs::StdIoWrapper::new(Volume {
            f,
            base,
            len: end - base,
            pos: 0,
        }),
        fatfs::FsOptions::new(),
    )?;
    {
        let root = fs.root_dir();
        if clear {
            match root.remove(member) {
                Err(fatfs::Error::NotFound) => {}
                Err(e) => return Err(e.into()),
                _ => {}
            }
        } else {
            io::copy(&mut root.open_file(member)?, &mut io::stdout().lock())?;
        }
    }
    if clear {
        fs.unmount()?;
    }
    Ok(())
}
