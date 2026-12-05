package aegis

import (
 "testing"
 "time"
)
func TestClientQualificationEvidence(t *testing.T){
 q:=ClientQualification{Platform:"ios"}
 r,e:=EvaluateClientQualification(q,true);if e!=nil||r.Passed!=0||r.Required!=14{t.Fatal(r,e)}
 for _,id:=range clientChecks{q.Checks=append(q.Checks,ClientCheck{ID:id,Passed:true,PhysicalDevice:true,EvidenceSHA256:digest(id),Duration:30*24*time.Hour,Cycles:100})}
 r,e=EvaluateClientQualification(q,true);if e!=nil||r.Passed!=14||len(r.Missing)!=0{t.Fatal(r,e)}
 r,e=EvaluateClientQualification(q,false);if e!=nil||r.Passed!=13||r.Required!=13{t.Fatal(r,e)}
 for i:=range q.Checks{switch q.Checks[i].ID{case "continuous_168h":q.Checks[i].Duration=167*time.Hour;case "sleep_resume_100":q.Checks[i].Cycles=99;case "leak_tests":q.Checks[i].PhysicalDevice=false;case "energy":q.Checks[i].EvidenceSHA256=""}}
 r,e=EvaluateClientQualification(q,true);if e!=nil||r.Passed!=10||len(r.Missing)!=4{t.Fatal(r,e)}
 q.Checks=append(q.Checks,q.Checks[0]);if _,e=EvaluateClientQualification(q,true);e==nil{t.Fatal("accepted duplicate evidence")}
}
