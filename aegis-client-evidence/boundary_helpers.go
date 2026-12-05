package aegis

import (
 "crypto/ed25519"
 "reflect"
)

// Exact function from aegis/controller.go in the reviewed private revision.
func nilBoundary(v any)bool{
 if v==nil{return true}
 x:=reflect.ValueOf(v)
 switch x.Kind(){case reflect.Chan,reflect.Func,reflect.Interface,reflect.Map,reflect.Ptr,reflect.Slice:return x.IsNil()}
 return false
}

// Exact function from aegis/manifest.go in the reviewed private revision.
func provisionedSigningKey(k ed25519.PublicKey)bool{
 if len(k)!=ed25519.PublicKeySize{return false}
 var nonzero byte
 for _,v:=range k{nonzero|=v}
 return nonzero!=0
}
