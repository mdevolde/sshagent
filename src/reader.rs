use std::fmt::Error;

pub struct Reader<'a> {
    buffer: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buffer: &'a [u8]) -> Self {
        Self { buffer }
    }

    pub fn size(&self) -> usize {
        self.buffer.len()
    }

    pub fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        if length > self.buffer.len() {
            return Err(Error);
        }
        let (head, tail) = self.buffer.split_at(length);
        self.buffer = tail;
        Ok(head)
    }

    pub fn read_u8(&mut self) -> Result<u8, Error> {
        let byte = self.take(1)?[0];
        Ok(byte)
    }

    pub fn read_u32(&mut self) -> Result<u32, Error> {
        let arr = self.take(4)?.try_into().map_err(|_| Error)?;
        Ok(u32::from_le_bytes(arr))
    }

    pub fn read_string(&mut self) -> Result<&'a [u8], Error> {
        let size_arr = self.take(4)?.try_into().map_err(|_| Error)?;
        let size = u32::from_le_bytes(size_arr);
        self.take(size as usize)
    }

    pub fn read_mpint(&mut self) -> Result<&'a [u8], Error> {
        let size_arr = self.take(4)?.try_into().map_err(|_| Error)?;
        let size = u32::from_be_bytes(size_arr);
        self.take(size as usize)
    }
}
