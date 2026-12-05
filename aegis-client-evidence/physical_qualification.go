package aegis

import (
 "context"
 "errors"
 "strings"
 "time"
 "unicode"
 "unicode/utf8"
)

// PhysicalBinding uses pseudonymous device and exact artifact digests, not
// raw serial numbers or credentials. OSBuild must identify the tested OS build.
type PhysicalBinding struct {
 Platform, OSBuild string
 DeviceSHA256, BuildSHA256, ConfigSHA256 string
}

// PhysicalCheck is a reviewed evidence envelope, not proof by itself.
// FailedAttempts records prior failures rather than hiding them. The verifier
// must check the actual artifact, outcome and exact check/device/build binding.
type PhysicalCheck struct {
 Check ClientCheck
 Binding PhysicalBinding
 Started, Finished time.Time
 Attempts, FailedAttempts uint64
 PeakFootprintBytes uint64
 LeakOutcome string
}
type PhysicalQualification struct {
 Binding PhysicalBinding
 Checks []PhysicalCheck
}
type PhysicalEvidenceVerifier func(context.Context,PhysicalCheck)error

func nonzeroDigest(s string)bool{return validDigest(s)&&s!=strings.Repeat("0",64)}
func bindingValid(b PhysicalBinding)bool{
 switch b.Platform{case "ios","android","windows","macos":default:return false}
 if len(b.OSBuild)<1||len(b.OSBuild)>128||!utf8.ValidString(b.OSBuild)||strings.TrimSpace(b.OSBuild)!=b.OSBuild{return false}
 for _,r:=range b.OSBuild{if unicode.IsControl(r){return false}}
 return nonzeroDigest(b.DeviceSHA256)&&nonzeroDigest(b.BuildSHA256)&&nonzeroDigest(b.ConfigSHA256)
}

// EvaluatePhysicalQualification requires actual external artifact verification.
// Never use a no-op verifier in production. The caller supplies trustworthy time.
// The original EvaluateClientQualification remains a structural-only legacy API.
func EvaluatePhysicalQualification(ctx context.Context,q PhysicalQualification,production bool,now time.Time,verify PhysicalEvidenceVerifier)(QualificationStatus,error){
 out:=QualificationStatus{}
 if nilBoundary(ctx)||verify==nil||now.IsZero()||!bindingValid(q.Binding){return out,errors.New("physical qualification prerequisites unavailable")}
 if e:=ctx.Err();e!=nil{return out,e}
 rows:=map[string]PhysicalCheck{}
 for _,v:=range q.Checks{
  id:=v.Check.ID;known:=false;for _,k:=range clientChecks{if k==id{known=true;break}}
  if !known||v.Check.Duration<0||v.FailedAttempts>v.Attempts{return out,errors.New("invalid physical check")}
  switch v.LeakOutcome{case "","none","observed","unknown":default:return out,errors.New("invalid leakage outcome")}
  if _,exists:=rows[id];exists{return out,errors.New("duplicate physical check")};rows[id]=v
 }
 for _,id:=range clientChecks{
  if id=="production_30d"&&!production{continue}
  out.Required++
  v,ok:=rows[id];c:=v.Check
  good:=ok&&v.Binding==q.Binding&&c.Passed&&c.PhysicalDevice&&nonzeroDigest(c.EvidenceSHA256)&&v.Attempts>0&&v.FailedAttempts<v.Attempts
  good=good&&v.LeakOutcome!="observed"&&!v.Started.IsZero()&&v.Started.Before(v.Finished)&&!v.Finished.After(now)&&c.Duration<=v.Finished.Sub(v.Started)
  switch id{
  case "continuous_168h":good=good&&c.Duration>=168*time.Hour
  case "production_30d":good=good&&c.Duration>=30*24*time.Hour
  case "sleep_resume_100","network_change_100":good=good&&c.Cycles>=100
  case "memory_peak":good=good&&v.PeakFootprintBytes>0
  case "leak_tests":good=good&&v.LeakOutcome=="none"
  }
  if good {
   if e:=ctx.Err();e!=nil{return QualificationStatus{},e}
   good=callPhysicalVerifier(ctx,v,verify)==nil
   if e:=ctx.Err();e!=nil{return QualificationStatus{},e}
  }
  if good{out.Passed++}else{out.Missing=append(out.Missing,id)}
 }
 return out,nil
}

// A verifier failure or panic cannot be interpreted as a passed check.
func callPhysicalVerifier(ctx context.Context,v PhysicalCheck,verify PhysicalEvidenceVerifier)(err error){
 completed:=false
 defer func(){if !completed{_ = recover();err=errors.New("physical evidence verifier panicked")}}()
 err=verify(ctx,v);completed=true;return
}
