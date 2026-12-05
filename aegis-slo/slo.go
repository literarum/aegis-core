package aegis

import (
 "errors"
 "sort"
 "time"
)

// Availability observations explicitly distinguish unavailable and unknown.
// Eligible is independent evidence of a usable secure route, not inferred
// from whether the controller succeeded. Unknown periods remain visible.
type Observation uint8
const ( Unobserved Observation=iota; Available; Unavailable )
type Interval struct{
 From,To time.Time
 ProtectedAccess,EligibleRoute,Infrastructure Observation
}
type SLOReport struct{
 ObservedWindow,AccessAvailable,AccessUnavailable,AccessUnknown time.Duration
 ConditionalAvailable,ConditionalUnavailable,ConditionalUnknown time.Duration
 RouteUnavailable,RouteUnknown time.Duration
 InfrastructureAvailable,InfrastructureUnavailable,InfrastructureUnknown time.Duration
}
func validObs(v Observation)bool{return v<=Unavailable}
func SummarizeSLO(from,to time.Time,intervals []Interval)(SLOReport,error){
 var out SLOReport
 if from.IsZero()||to.IsZero()||!to.After(from)||to.Sub(from)>366*24*time.Hour{return out,errors.New("invalid observation window")}
 if len(intervals)>1000000{return out,errors.New("too many samples")}
 out.ObservedWindow=to.Sub(from)
 rows:=append([]Interval(nil),intervals...);sort.Slice(rows,func(i,j int)bool{return rows[i].From.Before(rows[j].From)})
 cursor:=from
 addUnknown:=func(d time.Duration){out.AccessUnknown+=d;out.RouteUnknown+=d;out.InfrastructureUnknown+=d}
 for _,r:=range rows{
  if !r.To.After(r.From)||r.From.Before(cursor)||r.From.Before(from)||r.To.After(to)||
  !validObs(r.ProtectedAccess)||!validObs(r.EligibleRoute)||!validObs(r.Infrastructure){return SLOReport{},errors.New("invalid or overlapping sample")}
  if r.EligibleRoute==Unavailable&&r.ProtectedAccess==Available{return SLOReport{},errors.New("inconsistent evidence")}
  addUnknown(r.From.Sub(cursor));d:=r.To.Sub(r.From);cursor=r.To
  switch r.ProtectedAccess{case Available:out.AccessAvailable+=d;case Unavailable:out.AccessUnavailable+=d;default:out.AccessUnknown+=d}
  switch r.Infrastructure{case Available:out.InfrastructureAvailable+=d;case Unavailable:out.InfrastructureUnavailable+=d;default:out.InfrastructureUnknown+=d}
  switch r.EligibleRoute {
  case Available:
   switch r.ProtectedAccess{case Available:out.ConditionalAvailable+=d;case Unavailable:out.ConditionalUnavailable+=d;default:out.ConditionalUnknown+=d}
  case Unavailable:out.RouteUnavailable+=d
  default:out.RouteUnknown+=d
  }
 }
 addUnknown(to.Sub(cursor))
 return out,nil
}
// Lower bound treats unknown intervals as not demonstrated available.
func (r SLOReport) AccessLowerBound()float64{if r.ObservedWindow<=0{return 0};return float64(r.AccessAvailable)/float64(r.ObservedWindow)}
// RecoveryP95 reports the nearest-rank empirical statistic, not an SLO claim.
// Invalid negative durations and empty populations are rejected.
func RecoveryP95(samples []time.Duration)(time.Duration,error){
 if len(samples)==0||len(samples)>1000000{return 0,errors.New("invalid sample count")}
 rows:=append([]time.Duration(nil),samples...);for _,x:=range rows{if x<0{return 0,errors.New("negative recovery duration")}}
 sort.Slice(rows,func(i,j int)bool{return rows[i]<rows[j]})
 rank:=(95*len(rows)+99)/100
 return rows[rank-1],nil
}
