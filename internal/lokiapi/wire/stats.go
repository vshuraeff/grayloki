package wire

type QueryStats struct {
	Summary  SummaryStats    `json:"summary"`
	Querier  QuerierStats    `json:"querier"`
	Ingester IngesterStats   `json:"ingester"`
	Cache    CacheStats      `json:"cache"`
	Index    QueryIndexStats `json:"index"`
}

type SummaryStats struct {
	BytesProcessedPerSecond               int64   `json:"bytesProcessedPerSecond"`
	LinesProcessedPerSecond               int64   `json:"linesProcessedPerSecond"`
	TotalBytesProcessed                   int64   `json:"totalBytesProcessed"`
	TotalLinesProcessed                   int64   `json:"totalLinesProcessed"`
	ExecTime                              float64 `json:"execTime"`
	QueueTime                             float64 `json:"queueTime"`
	Subqueries                            int64   `json:"subqueries"`
	TotalEntriesReturned                  int64   `json:"totalEntriesReturned"`
	Splits                                int64   `json:"splits"`
	Shards                                int64   `json:"shards"`
	TotalPostFilterLines                  int64   `json:"totalPostFilterLines"`
	TotalStructuredMetadataBytesProcessed int64   `json:"totalStructuredMetadataBytesProcessed"`
}

type QuerierStats struct {
	Store           StoreStats `json:"store"`
	QuerierExecTime float64    `json:"querierExecTime"`
}

type IngesterStats struct {
	TotalReached       int32      `json:"totalReached"`
	TotalChunksMatched int64      `json:"totalChunksMatched"`
	TotalBatches       int64      `json:"totalBatches"`
	TotalLinesSent     int64      `json:"totalLinesSent"`
	Store              StoreStats `json:"store"`
	RecvWaitTime       float64    `json:"recvWaitTime,omitempty"`
}

type StoreStats struct {
	TotalChunksRef                    int64           `json:"totalChunksRef"`
	TotalChunksDownloaded             int64           `json:"totalChunksDownloaded"`
	ChunksDownloadTime                int64           `json:"chunksDownloadTime"`
	QueryReferencedStructuredMetadata bool            `json:"queryReferencedStructuredMetadata"`
	QueryUsedV2Engine                 bool            `json:"queryUsedV2Engine"`
	Chunk                             ChunkStats      `json:"chunk"`
	ChunkRefsFetchTime                int64           `json:"chunkRefsFetchTime"`
	CongestionControlLatency          int64           `json:"congestionControlLatency"`
	PipelineWrapperFilteredLines      int64           `json:"pipelineWrapperFilteredLines"`
	DataObject                        DataObjectStats `json:"dataobj"`
}

type ChunkStats struct {
	HeadChunkBytes                      int64 `json:"headChunkBytes"`
	HeadChunkLines                      int64 `json:"headChunkLines"`
	DecompressedBytes                   int64 `json:"decompressedBytes"`
	DecompressedLines                   int64 `json:"decompressedLines"`
	CompressedBytes                     int64 `json:"compressedBytes"`
	TotalDuplicates                     int64 `json:"totalDuplicates"`
	PostFilterLines                     int64 `json:"postFilterLines"`
	HeadChunkStructuredMetadataBytes    int64 `json:"headChunkStructuredMetadataBytes"`
	DecompressedStructuredMetadataBytes int64 `json:"decompressedStructuredMetadataBytes"`
}

type DataObjectStats struct {
	PrePredicateDecompressedRows                    int64 `json:"prePredicateDecompressedRows"`
	PrePredicateDecompressedBytes                   int64 `json:"prePredicateDecompressedBytes"`
	PrePredicateDecompressedStructuredMetadataBytes int64 `json:"prePredicateDecompressedStructuredMetadataBytes"`
	PostPredicateRows                               int64 `json:"postPredicateRows"`
	PostPredicateDecompressedBytes                  int64 `json:"postPredicateDecompressedBytes"`
	PostPredicateStructuredMetadataBytes            int64 `json:"postPredicateStructuredMetadataBytes"`
	PostFilterRows                                  int64 `json:"postFilterRows"`
	PagesScanned                                    int64 `json:"pagesScanned"`
	PagesDownloaded                                 int64 `json:"pagesDownloaded"`
	PagesDownloadedBytes                            int64 `json:"pagesDownloadedBytes"`
	PageBatches                                     int64 `json:"pageBatches"`
	TotalRowsAvailable                              int64 `json:"totalRowsAvailable"`
	TotalPageDownloadTime                           int64 `json:"totalPageDownloadTime"`
}

type CacheStats struct {
	Chunk               CacheCounters `json:"chunk"`
	Index               CacheCounters `json:"index"`
	Result              CacheCounters `json:"result"`
	StatsResult         CacheCounters `json:"statsResult"`
	VolumeResult        CacheCounters `json:"volumeResult"`
	SeriesResult        CacheCounters `json:"seriesResult"`
	LabelResult         CacheCounters `json:"labelResult"`
	InstantMetricResult CacheCounters `json:"instantMetricResult"`
}

type CacheCounters struct {
	EntriesFound      int32 `json:"entriesFound"`
	EntriesRequested  int32 `json:"entriesRequested"`
	EntriesStored     int32 `json:"entriesStored"`
	BytesReceived     int64 `json:"bytesReceived"`
	BytesSent         int64 `json:"bytesSent"`
	Requests          int32 `json:"requests"`
	DownloadTime      int64 `json:"downloadTime"`
	QueryLengthServed int64 `json:"queryLengthServed"`
}

type QueryIndexStats struct {
	TotalChunks         int64   `json:"totalChunks"`
	PostFilterChunks    int64   `json:"postFilterChunks"`
	ShardsDuration      int64   `json:"shardsDuration"`
	UsedBloomFilters    bool    `json:"usedBloomFilters"`
	TotalStreams        int64   `json:"totalStreams"`
	ChunkRefsLookupTime float64 `json:"chunkRefsLookupTime"`
	BloomFilterTime     float64 `json:"bloomFilterTime"`
}
