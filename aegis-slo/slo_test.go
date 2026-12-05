package aegis

import (
 "testing"
 "time"
)
func TestSLOSeparatesFailureAndUnknown(t *testing.T){
 min:=time.Minute
 rows:=[]Interval{
  {start.Add(2*min),start.Add(5*min),Unavailable,Available,Available},
  {start,start.Add(min),Available,Available,Available},
  {start.Add(5*min),start.Add(6*min),Unavailable,Unavailable,Unavailable},
 }
 r,e:=SummarizeSLO(start,start.Add(10*min),rows);if e!=nil{t.Fatal(e)}
 if r.AccessAvailable!=min||r.AccessUnavailable!=4*min||r.AccessUnknown!=5*min||
 r.ConditionalAvailable!=min||r.ConditionalUnavailable!=3*min||r.RouteUnavailable!=min||r.RouteUnknown!=5*min||
 r.InfrastructureAvailable!=4*min||r.InfrastructureUnavailable!=min||r.InfrastructureUnknown!=5*min||
 r.AccessLowerBound()!=0.1{t.Fatal(r)}
 rows=append(rows,rows[0]);if _,e=SummarizeSLO(start,start.Add(10*min),rows);e==nil{t.Fatal("accepted overlap")}
}
func TestRecoveryP95(t *testing.T){
 a:=make([]time.Duration,100);for i:=range a{a[i]=time.Duration(100-i)*time.Millisecond}
 p,e:=RecoveryP95(a);if e!=nil||p!=95*time.Millisecond{t.Fatal(p,e)}
 if _,e=RecoveryP95(nil);e==nil{t.Fatal("accepted empty sample")}
}
