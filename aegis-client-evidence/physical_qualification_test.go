package aegis

import (
 "context"
 "errors"
 "strings"
 "testing"
 "time"
)
func physicalFixture(now time.Time)PhysicalQualification{
 b:=PhysicalBinding{Platform:"ios",OSBuild:"fixture-build",DeviceSHA256:digest("device"),BuildSHA256:digest("app"),ConfigSHA256:digest("config")}
 q:=PhysicalQualification{Binding:b}
 for _,id:=range clientChecks{q.Checks=append(q.Checks,PhysicalCheck{Check:ClientCheck{ID:id,Passed:true,PhysicalDevice:true,EvidenceSHA256:digest(id),Duration:30*24*time.Hour,Cycles:100},Binding:b,Started:now.Add(-31*24*time.Hour),Finished:now,Attempts:2,FailedAttempts:1,PeakFootprintBytes:1024,LeakOutcome:"none"})}
 return q
}
func TestPhysicalQualificationRequiresBoundArtifactReview(t *testing.T){
 now:=time.Date(2026,11,30,0,0,0,0,time.UTC);q:=physicalFixture(now);calls:=0
 verifier:=func(_ context.Context,v PhysicalCheck)error{calls++;if v.Check.EvidenceSHA256!=digest(v.Check.ID){return errors.New("fixture mismatch")};return nil}
 v,e:=EvaluatePhysicalQualification(context.Background(),q,true,now,verifier)
 if e!=nil||v.Passed!=14||calls!=14||len(v.Missing)!=0{t.Fatal(v,e,calls)}
 if _,e=EvaluatePhysicalQualification(context.Background(),q,true,now,nil);e==nil{t.Fatal("accepted missing verifier")}
 calls=0;q.Checks[0].Binding.BuildSHA256=digest("different build");q.Checks[1].Check.EvidenceSHA256=strings.Repeat("0",64);q.Checks[2].Check.EvidenceSHA256=digest("wrong evidence")
 v,e=EvaluatePhysicalQualification(context.Background(),q,true,now,verifier)
 if e!=nil||v.Passed!=11||calls!=12||len(v.Missing)!=3{t.Fatal(v,e,calls)}
}
func TestPhysicalQualificationRejectsMissingMeasurements(t *testing.T){
 now:=time.Now();q:=physicalFixture(now)
 for i:=range q.Checks{v:=&q.Checks[i];switch v.Check.ID{case "memory_peak":v.PeakFootprintBytes=0;case "leak_tests":v.LeakOutcome="observed";case "sleep_resume_100":v.Check.Cycles=99;case "continuous_168h":v.Started=now.Add(-time.Hour);case "energy":v.Finished=now.Add(time.Hour);case "background":v.FailedAttempts=v.Attempts}}
 v,e:=EvaluatePhysicalQualification(context.Background(),q,true,now,func(context.Context,PhysicalCheck)error{return nil})
 if e!=nil||v.Passed!=8||len(v.Missing)!=6{t.Fatal(v,e)}
}
func TestPhysicalQualificationCancellationAndDuplicate(t *testing.T){
 now:=time.Now();q:=physicalFixture(now)
 ctx,cancel:=context.WithCancel(context.Background());calls:=0
 v,e:=EvaluatePhysicalQualification(ctx,q,true,now,func(context.Context,PhysicalCheck)error{calls++;cancel();return nil})
 if !errors.Is(e,context.Canceled)||v.Passed!=0||calls!=1{t.Fatal(v,e,calls)}
 q.Checks=append(q.Checks,q.Checks[0]);if _,e=EvaluatePhysicalQualification(context.Background(),q,true,now,func(context.Context,PhysicalCheck)error{return nil});e==nil{t.Fatal("accepted duplicate check")}
}
