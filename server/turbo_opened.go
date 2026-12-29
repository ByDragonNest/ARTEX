package server

import (
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// turboOpened is the network of a task Turbo opened before it lost that power:
// nothing here is removed automatically, an operator removes each entry or takes
// it over.
type turboOpened struct {
	Rows []turboOpenedRow `json:"rows"`
	Pins []*db.TargetPin  `json:"pins"`
}

type turboOpenedRow struct {
	db.TaskScope
	// Egress is the network frozen for a company row.
	Egress []db.ScopeEgress `json:"egress,omitempty"`
}

// taskScopeNetworkViews returns the entries Turbo opened and, for every company
// an operator may still approve on this task, what approving it would freeze.
//
// A Turbo row is an approved, unexpanded row of the task with source "turbo" or
// "auto": a person who approves always writes "manual", so an approved auto row
// comes from Turbo only.
func (s *Server) taskScopeNetworkViews(taskID int64, rows []db.TaskScope) (turboOpened, map[string][]db.ScopeEgress, error) {
	opened := turboOpened{Rows: []turboOpenedRow{}, Pins: []*db.TargetPin{}}
	preview := map[string][]db.ScopeEgress{}
	pg := s.m.PG()
	for _, row := range rows {
		turbo := row.TaskID == taskID && row.ApprovedByOperator && !row.Expanded &&
			(row.Source == db.DecidedByTurbo || row.Source == "auto")
		company := row.Kind == "company" && row.CompanyID != nil
		if company && (turbo || !row.ApprovedByOperator) {
			entries, err := pg.CompanyEgressPreview(*row.CompanyID)
			if err != nil {
				return opened, nil, err
			}
			preview[strconv.FormatInt(*row.CompanyID, 10)] = entries
		}
		if !turbo {
			continue
		}
		switch row.Kind {
		case "company", "root_domain", "subdomain", "ip", "cidr":
		default:
			continue // the other kinds open no network
		}
		entry := turboOpenedRow{TaskScope: row}
		if company {
			egress, err := pg.CompanyEgressForTask(taskID, *row.CompanyID)
			if err != nil {
				return opened, nil, err
			}
			entry.Egress = egress
		}
		opened.Rows = append(opened.Rows, entry)
	}
	pins, err := pg.ListTargetPins(db.TargetScopeRef{TaskID: taskID})
	if err != nil {
		return opened, nil, err
	}
	for _, pin := range pins {
		if pin.Status == db.TargetPinActive && pin.DecidedBy == db.DecidedByTurbo {
			opened.Pins = append(opened.Pins, pin)
		}
	}
	return opened, preview, nil
}
