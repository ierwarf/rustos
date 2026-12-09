/* RustOS static PE FreeType allocator and no-stdio stream interface. */
#include <ft2build.h>
#include FT_CONFIG_CONFIG_H
#include <freetype/internal/ftdebug.h>
#include <freetype/internal/ftstream.h>
#include <freetype/ftsystem.h>
#include <freetype/fterrors.h>
#include <freetype/fttypes.h>

FT_CALLBACK_DEF( void * )
ft_alloc( FT_Memory memory, long size )
{
    FT_UNUSED( memory );
    return ft_smalloc( (size_t)size );
}

FT_CALLBACK_DEF( void * )
ft_realloc( FT_Memory memory, long cur_size, long new_size, void *block )
{
    FT_UNUSED( memory );
    FT_UNUSED( cur_size );
    return ft_srealloc( block, (size_t)new_size );
}

FT_CALLBACK_DEF( void )
ft_free( FT_Memory memory, void *block )
{
    FT_UNUSED( memory );
    ft_sfree( block );
}

FT_BASE_DEF( FT_Error )
FT_Stream_Open( FT_Stream stream, const char *filepathname )
{
    FT_UNUSED( filepathname );
    if ( !stream )
        return FT_THROW( Invalid_Stream_Handle );
    stream->descriptor.pointer = NULL;
    stream->pathname.pointer   = (char *)filepathname;
    stream->base               = NULL;
    stream->pos                = 0;
    stream->read               = NULL;
    stream->close              = NULL;
    return FT_THROW( Cannot_Open_Resource );
}

FT_BASE_DEF( FT_Memory )
FT_New_Memory( void )
{
    FT_Memory memory = (FT_Memory)ft_smalloc( sizeof( *memory ) );
    if ( memory )
    {
        memory->user    = NULL;
        memory->alloc   = ft_alloc;
        memory->realloc = ft_realloc;
        memory->free    = ft_free;
    }
    return memory;
}

FT_BASE_DEF( void )
FT_Done_Memory( FT_Memory memory )
{
    ft_sfree( memory );
}
