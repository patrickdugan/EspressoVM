//! Strict subset of little-endian fixed-int bincode for the pinned, acyclic schema.
//! Never give Vec a size hint from the wire. Charge every vector before visiting it.
use serde::de::{self, Deserialize, DeserializeSeed, Visitor, value::Error};

struct Decoder<'a> {
    buf: &'a [u8],
    items: usize,
}
fn invalid() -> Error {
    de::Error::custom("invalid proof envelope")
}
impl Decoder<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (a,b) = self.buf.split_at_checked(N).ok_or_else(invalid)?;
        self.buf=b;
        Ok(a.try_into().unwrap())
    }
}
pub fn decode<'a,T: Deserialize<'a> + serde::Serialize>(bytes: &'a [u8]) -> Option<T> {
    let mut d = Decoder{buf:bytes, items:bytes.len()};
    let x=T::deserialize(&mut d).ok()?;
    (d.buf.is_empty() && bincode::serialize(&x).ok()? == bytes).then_some(x)
}

struct Elements<'a,'b>(&'a mut Decoder<'b>, usize);
impl<'de> de::SeqAccess<'de> for &mut Elements<'_,'de> {
    type Error = Error;
    fn next_element_seed<T:DeserializeSeed<'de>>(&mut self, seed:T) -> Result<Option<T::Value>, Error> {
        if self.1 == 0 {return Ok(None)}
        self.1-=1;
        seed.deserialize(&mut *self.0).map(Some)
    }
}
macro_rules! unsigned {
    ($method:ident,$visit:ident,$ty:ty) => {
        fn $method<V: Visitor<'de>>(self,v:V)->Result<V::Value, Error> {
            v.$visit(<$ty>::from_le_bytes(self.take()?))
        }
    }
}
impl<'de> de::Deserializer<'de> for &mut Decoder<'de> {
    type Error=Error;
    unsigned!(deserialize_u8,visit_u8,u8);
    unsigned!(deserialize_u16,visit_u16,u16);
    unsigned!(deserialize_u32,visit_u32,u32);
    unsigned!(deserialize_u64,visit_u64,u64);
    unsigned!(deserialize_u128,visit_u128,u128);
    fn deserialize_bool<V:Visitor<'de>>(self,v:V)->Result<V::Value, Error>{
        match self.take()? { [0]=>v.visit_bool(false),[1]=>v.visit_bool(true),_=>Err(invalid()) }
    }
    fn deserialize_option<V:Visitor<'de>>(self,v:V)->Result<V::Value, Error>{
        match self.take()? { [0]=>v.visit_none(),[1]=>v.visit_some(self),_=>Err(invalid()) }
    }
    fn deserialize_seq<V:Visitor<'de>>(self,v:V)->Result<V::Value, Error>{
        let n=usize::try_from(u64::from_le_bytes(self.take()?)).map_err(|_|invalid())?;
        if n>self.buf.len() || n>16384 {return Err(invalid())}
        self.items=self.items.checked_sub(n).ok_or_else(invalid)?;
        self.deserialize_tuple(n,v)
    }
    fn deserialize_tuple<V:Visitor<'de>>(self,n:usize,v:V)->Result<V::Value, Error>{
        let mut seq=Elements(self,n);
        let x=v.visit_seq(&mut seq)?;
        if seq.1!=0 {return Err(invalid())}
        Ok(x)
    }
    fn deserialize_tuple_struct<V:Visitor<'de>>(self,_:&'static str,n:usize,v:V)->Result<V::Value, Error>{
        self.deserialize_tuple(n,v)
    }
    fn deserialize_struct<V:Visitor<'de>>(self,_:&'static str,fields:&'static [&'static str],v:V)->Result<V::Value, Error>{
        self.deserialize_tuple(fields.len(),v)
    }
    fn deserialize_enum<V:Visitor<'de>>(self,_:&'static str,_:&'static [&'static str],v:V)->Result<V::Value, Error>{
        v.visit_enum(self)
    }
    fn deserialize_newtype_struct<V:Visitor<'de>>(self,_:&'static str,v:V)->Result<V::Value, Error>{
        v.visit_newtype_struct(self)
    }
    fn deserialize_any<V:Visitor<'de>>(self,_:V)->Result<V::Value, Error>{Err(invalid())}
    fn is_human_readable(&self)->bool{false}
    serde::forward_to_deserialize_any! {
        i8 i16 i32 i64 i128 f32 f64 char str string bytes byte_buf unit unit_struct
        map identifier ignored_any
    }
}
impl<'de> de::EnumAccess<'de> for &mut Decoder<'de> {
    type Error=Error;
    type Variant=Self;
    fn variant_seed<T:DeserializeSeed<'de>>(self,seed:T)->Result<(T::Value,Self),Error>{
        let id=u32::from_le_bytes(self.take()?);
        Ok((seed.deserialize(de::value::U32Deserializer::<Error>::new(id))?,self))
    }
}
impl<'de> de::VariantAccess<'de> for &mut Decoder<'de> {
    type Error=Error;
    fn unit_variant(self)->Result<(), Error>{Ok(())}
    fn newtype_variant_seed<T:DeserializeSeed<'de>>(self,seed:T)->Result<T::Value, Error>{
        seed.deserialize(self)
    }
    fn tuple_variant<V:Visitor<'de>>(self,n:usize,v:V)->Result<V::Value, Error>{
        de::Deserializer::deserialize_tuple(self,n,v)
    }
    fn struct_variant<V:Visitor<'de>>(self,fields:&'static [&'static str],v:V)->Result<V::Value, Error>{
        de::Deserializer::deserialize_tuple(self,fields.len(),v)
    }
}
