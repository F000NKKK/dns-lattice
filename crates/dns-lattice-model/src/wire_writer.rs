//! Internal destinations for the shared DNS wire encoder.

use dns_lattice_core::{Error, Result};

pub(crate) trait WireWrite {
    fn position(&self) -> usize;
    fn put(&mut self, bytes: &[u8]) -> Result<()>;
    fn patch_u16(&mut self, offset: usize, value: u16) -> Result<()>;

    fn put_byte(&mut self, value: u8) -> Result<()> {
        self.put(&[value])
    }

    fn put_u16(&mut self, value: u16) -> Result<()> {
        self.put(&value.to_be_bytes())
    }

    fn put_u32(&mut self, value: u32) -> Result<()> {
        self.put(&value.to_be_bytes())
    }
}

impl WireWrite for Vec<u8> {
    fn position(&self) -> usize {
        self.len()
    }

    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        self.extend_from_slice(bytes);
        Ok(())
    }

    fn patch_u16(&mut self, offset: usize, value: u16) -> Result<()> {
        self[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
        Ok(())
    }
}

pub(crate) struct SliceWriter<'a> {
    bytes: &'a mut [u8],
    position: usize,
}

impl<'a> SliceWriter<'a> {
    pub(crate) fn new(bytes: &'a mut [u8]) -> Self {
        let limit = bytes.len().min(usize::from(u16::MAX));
        Self {
            bytes: &mut bytes[..limit],
            position: 0,
        }
    }
}

impl WireWrite for SliceWriter<'_> {
    fn position(&self) -> usize {
        self.position
    }

    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self
            .position
            .checked_add(bytes.len())
            .ok_or(Error::MessageTooLong)?;
        let destination = self
            .bytes
            .get_mut(self.position..end)
            .ok_or(Error::MessageTooLong)?;
        destination.copy_from_slice(bytes);
        self.position = end;
        Ok(())
    }

    fn patch_u16(&mut self, offset: usize, value: u16) -> Result<()> {
        let end = offset.checked_add(2).ok_or(Error::MessageTooLong)?;
        let destination = self.bytes[..self.position]
            .get_mut(offset..end)
            .ok_or(Error::MessageTooLong)?;
        destination.copy_from_slice(&value.to_be_bytes());
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn write_u16(buf: &mut Vec<u8>, value: u16) {
    buf.extend_from_slice(&value.to_be_bytes());
}

#[cfg(test)]
pub(crate) fn write_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_be_bytes());
}
