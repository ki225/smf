package context

import (
	"errors"

	"github.com/free5gc/smf/internal/context/pool"
)

type recoverableIDs struct {
	pool *pool.LazyReusePool
}

type sessionIDAllocator interface {
	Allocate() (int64, error)
	FreeID(int64)
}

func newRecoverableIDs(minimum, maximum int64) *recoverableIDs {
	ids, err := pool.NewLazyReusePool(int(minimum), int(maximum))
	if err != nil {
		panic(err)
	}
	return &recoverableIDs{pool: ids}
}

func (ids *recoverableIDs) Allocate() (int64, error) {
	id, ok := ids.pool.Allocate()
	if !ok {
		return 0, errors.New("no available ID")
	}
	return int64(id), nil
}

func (ids *recoverableIDs) use(id int64) bool { return ids.pool.Use(int(id)) }

func (ids *recoverableIDs) FreeID(id int64) { ids.pool.Free(int(id)) }
